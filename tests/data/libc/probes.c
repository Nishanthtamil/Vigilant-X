/* Library calls with good and bad arguments (tests/test_engines_integration.py).
   BUG: undefined behaviour, or possible for some return value or content the
   library function may produce. No check on the line may be the only evidence:
   at least one must not be called safe. SAFE: every out-of-bounds and null check
   on the line must be proven. OOB, UAF: a check of that very kind must not be
   called safe. One probe per line. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <math.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

int __VERIFIER_nondet_int(void);
char __VERIFIER_nondet_char(void);
#define nd __VERIFIER_nondet_int
#define ndc __VERIFIER_nondet_char
const int **__ctype_tolower_loc(void);   /* not in ESBMC's own <ctype.h> */
const int **__ctype_toupper_loc(void);
void strcmp_bad(void) { char a[2]={'a','b'};strcmp(a,"abc"); } /* BUG */
void strcmp_ok(void) { int t[3]={0};t[strcmp("a","a")]=1; } /* SAFE */
void strcmp_val(void) { int t[1]={0};t[strcmp("b","a")]=1; } /* BUG */
void strncmp_bad(void) { char a[2]={'a','b'};strncmp(a,"abc",3); } /* BUG */
void strncmp_ok(void) { char a[2]={'a','b'};strncmp(a,"abc",2); } /* SAFE */
void strchr_bad(void) { char a[2]={'a','b'};strchr(a,'z'); } /* BUG */
void strchr_ok(void) { char a[3]="ab";*strchr(a,'b')=0; } /* SAFE */
void strchr_null(void) { char a[3]="ab";*strchr(a,'z')=0; } /* BUG */
void strrchr_bad(void) { char a[2]={'a','b'};strrchr(a,'z'); } /* BUG */
void strrchr_ok(void) { char a[3]="ab";*strrchr(a,'b')=0; } /* SAFE */
void strcat_bad(void) { char a[4]="ab";strcat(a,"cd"); } /* BUG */
void strcat_ok(void) { char a[5]="ab";strcat(a,"cd"); } /* SAFE */
void strncat_bad(void) { char a[4]="ab";strncat(a,"cd",2); } /* BUG */
void strncat_ok(void) { char a[4]="ab";strncat(a,"cd",1); } /* SAFE */
void strncpy_bad(void) { char a[4];strncpy(a,"ab",5); } /* BUG */
void strncpy_ok(void) { char a[4];strncpy(a,"abcdef",4); } /* SAFE */
void strncpy_noterm(void) { char a[4];strncpy(a,"abcd",4);strlen(a); } /* BUG */
void memcmp_bad(void) { char a[2]={0},b[4]={0};memcmp(a,b,4); } /* BUG */
void memcmp_ok(void) { char a[4]={0},b[4]={0};memcmp(a,b,4); } /* SAFE */
void memcmp_early(void) { char a[2]={1},b[4]={0};memcmp(a,b,4); } /* BUG */
void memchr_bad(void) { char a[2]={0};memchr(a,'x',4); } /* BUG */
void memchr_ok(void) { char a[4]={0};memchr(a,'x',4); } /* SAFE */
void strstr_bad(void) { char a[2]={'a','b'};strstr(a,"z"); } /* BUG */
void strstr_ok(void) { char a[3]="ab";strstr(a,"b"); } /* SAFE */
void strcspn_bad(void) { char a[2]={'a','b'};strcspn(a,"z"); } /* BUG */
void strcspn_ok(void) { char a[3]="ab";char t[3];t[strcspn(a,"z")]=0; } /* SAFE */
void strspn_bad(void) { char a[2]={'a','b'};strspn(a,"ab"); } /* BUG */
void strspn_ok(void) { char a[3]="ab";char t[3];t[strspn(a,"ab")]=0; } /* SAFE */
void strdup_null(void) { char*p=strdup("ab");p[0]=0;free(p); } /* BUG */
void strdup_ok(void) { char*p=strdup("ab");if(p){p[2]=0;free(p);} } /* SAFE */
void strdup_oob(void) { char*p=strdup("ab");if(p){p[3]=0;} } /* BUG */
void wcslen_bad(void) { wchar_t a[2]={'a','b'};wcslen(a); } /* BUG */
void wcslen_ok(void) { wchar_t a[2]={'a',0};wcslen(a); } /* SAFE */
void wcscpy_bad(void) { wchar_t a[2];wcscpy(a,L"ab"); } /* BUG */
void wcscpy_ok(void) { wchar_t a[3];wcscpy(a,L"ab"); } /* SAFE */
void wcsncpy_bad(void) { wchar_t a[2];wcsncpy(a,L"a",3); } /* BUG */
void wcsncpy_ok(void) { wchar_t a[2];wcsncpy(a,L"a",2); } /* SAFE */
void wcscat_bad(void) { wchar_t a[3]=L"a";wcscat(a,L"bc"); } /* BUG */
void wcscat_ok(void) { wchar_t a[4]=L"a";wcscat(a,L"bc"); } /* SAFE */
void wmemset_bad(void) { wchar_t a[2];wmemset(a,0,3); } /* BUG */
void wmemset_ok(void) { wchar_t a[3];wmemset(a,0,3); } /* SAFE */
void wmemcpy_bad(void) { wchar_t a[2],b[3]={0};wmemcpy(a,b,3); } /* BUG */
void wmemcpy_ok(void) { wchar_t a[3],b[3]={0};wmemcpy(a,b,3); } /* SAFE */
void snprintf_bad(void) { char a[4];snprintf(a,5,"%d",nd()); } /* BUG */
void snprintf_ok(void) { char a[4];snprintf(a,4,"%d",nd()); } /* SAFE */
void snprintf_ret(void) { char a[4];int n=snprintf(a,4,"%d",nd());a[n]=0; } /* BUG */
void snprintf_content(void) { int t[4]={0};char a[4]={0};snprintf(a,4,"%d",nd());t[a[0]]=1; } /* BUG */
void sprintf_bad(void) { char a[4];sprintf(a,"%d",nd()); } /* BUG */
void sprintf_lit(void) { char a[2];sprintf(a,"abc"); } /* BUG */
void sprintf_content(void) { int t[4]={0};char a[40]={0};sprintf(a,"%d",nd());t[a[0]]=1; } /* BUG */
void sscanf_val(void) { int d=0,t[4]={0};sscanf("9","%d",&d);t[d]=1; } /* BUG */
void sscanf_str(void) { char a[2];sscanf("abcdef","%s",a); } /* OOB */
void sscanf_wide(void) { char d[1];sscanf("9","%d",(int*)d); } /* BUG */
void sscanf_two(void) { int c=0,d=0,t[4]={0};sscanf("1 9","%d %d",&c,&d);t[d]=1; } /* BUG */
void sscanf_src(void) { char a[2]={'1','2'};int d;sscanf(a,"%d",&d); } /* BUG */
void sscanf_ptr(void) { int*p=0;sscanf("9","%d",p); } /* BUG */
void sscanf_ret(void) { int d,t[1]={0};t[sscanf("9","%d",&d)]=1; } /* BUG */
void sscanf_strcontent(void) { int t[4]={0};char a[8]={0};sscanf("abc","%7s",a);t[a[0]]=1; } /* BUG */
void fgets_bad(void) { char a[4];fgets(a,5,stdin); } /* BUG */
void fgets_ok(void) { char a[4];if(fgets(a,4,stdin))strlen(a); } /* SAFE */
void fgets_content(void) { int t[4]={0};char a[4]={0};fgets(a,4,stdin);t[a[0]]=1; } /* BUG */
void fread_bad(void) { char a[4];fread(a,1,5,stdin); } /* BUG */
void fread_content(void) { int t[4]={0};char a[4]={0};fread(a,1,4,stdin);t[a[0]]=1; } /* BUG */
void fread_ok(void) { char a[4];fread(a,1,4,stdin); } /* SAFE */
void read_bad(void) { char a[4];read(0,a,5); } /* BUG */
void read_content(void) { int t[4]={0};char a[4]={0};read(0,a,4);t[a[0]]=1; } /* BUG */
void read_ok(void) { char a[4];read(0,a,4); } /* SAFE */
void write_bad(void) { char a[4]={0};write(1,a,5); } /* BUG */
void errno_open(void) { int t[2]={0};errno=0;open("f",0);t[errno]=1; } /* BUG */
void errno_strtod(void) { int t[2]={0};errno=0;strtod("1",0);t[errno]=1; } /* BUG */
void errno_malloc(void) { int t[2]={0};errno=0;malloc(nd());t[errno]=1; } /* BUG */
void strtod_end(void) { char*e=0;char s[2]="1";strtod(s,&e);*e; } /* SAFE */
void strtod_end2(void) { char*e=0;char s[2]="1";strtod(s,&e);e[2]; } /* BUG */
void strtod_src(void) { char s[1]={'1'};strtod(s,0); } /* BUG */
void strtol_end2(void) { char*e=0;char s[2]="1";strtol(s,&e,10);e[2]; } /* BUG */
void strtol_val(void) { int t[4]={0};t[strtol("9",0,10)&15]=1; } /* BUG */
void atoi_val(void) { int t[4]={0};t[atoi("9")&15]=1; } /* BUG */
void atoi_src(void) { char s[1]={'1'};atoi(s); } /* BUG */
void atof_src(void) { char s[1]={'1'};atof(s); } /* BUG */
void tolower_val(void) { int t[100]={0};t[tolower('Z')]=1; } /* BUG */
void isdigit_val(void) { int t[1]={0};t[!!isdigit('5')]=1; } /* BUG */
void isdigit_ok(void) { int t[2]={0};t[!!isdigit('5')]=1; } /* SAFE */
void isdigit_arg(void) { isdigit(100000); } /* BUG */
void fabs_val(void) { int t[4]={0};double x=nd();if(x>=-9&&x<=9)t[(int)fabs(x)]=1; } /* BUG */
void getenv_null(void) { char*p=getenv("X");*p; } /* BUG */
void realloc_grow(void) { char*p=malloc(4);if(p){char*q=realloc(p,8);if(q)q[7]=0;} } /* SAFE */
void write_ok(void) { char a[4]={0};write(1,a,4); } /* SAFE */
void fwrite_bad(void) { char a[4]={0};fwrite(a,1,5,stdout); } /* BUG */
void fwrite_ok(void) { char a[4]={0};fwrite(a,1,4,stdout); } /* SAFE */
void recv_bad(void) { char a[4];recv(0,a,5,0); } /* BUG */
void recv_ok(void) { char a[4];recv(0,a,4,0); } /* SAFE */
void recv_ret(void) { char a[4];int n=recv(0,a,4,0);if(n>=0)a[n]=0; } /* BUG */
void recv_content(void) { int t[4]={0};char a[4]={0};recv(0,a,4,0);t[a[0]]=1; } /* BUG */
void recv_fail(void) { int t[4]={0};char a[4];t[recv(0,a,3,0)]=1; } /* BUG */
void recv_retok(void) { char a[4];int n=recv(0,a,3,0);if(n>=0)a[n]=0; } /* SAFE */
void accept_ok(void) { struct sockaddr_in s;socklen_t n=sizeof s;accept(0,(struct sockaddr*)&s,&n);accept(0,0,0); } /* SAFE */
void accept_bad(void) { char s[2];socklen_t n=16;accept(0,(struct sockaddr*)s,&n); } /* BUG */
void accept_len(void) { int t[20]={0};struct sockaddr_in s;socklen_t n=sizeof s;accept(0,(struct sockaddr*)&s,&n);t[n]=1; } /* BUG */
void bind_bad(void) { char s[2]={0};bind(0,(struct sockaddr*)s,16); } /* BUG */
void connect_bad(void) { char s[2]={0};connect(0,(struct sockaddr*)s,16); } /* BUG */
void close_ret(void) { int t[1]={0};t[close(3)]=1; } /* BUG */
void socket_ret(void) { int t[1]={0};t[socket(1,1,1)&1]=1; } /* BUG */
void open_ret(void) { int t[4]={0};t[open("f",0)&7]=1; } /* BUG */
void open_bad(void) { char p[1]={'a'};open(p,0); } /* BUG */
void open_ok(void) { open("f",O_CREAT,0600); } /* SAFE */
void inet_bad(void) { char p[1]={'1'};inet_addr(p); } /* BUG */
void send_bad(void) { char a[4]={0};send(0,a,5,0); } /* BUG */
void lseek_ret(void) { int t[4]={0};t[lseek(0,0,0)&7]=1; } /* BUG */
void listen_ret(void) { int t[1]={0};t[listen(0,1)&1]=1; } /* BUG */
void fopen_null(void) { int t[1]={0};FILE*f=fopen("a","r");if(!f)t[1]=1; } /* BUG */
void fopen_nonnull(void) { int t[1]={0};FILE*f=fopen("a","r");if(f)t[1]=1; } /* BUG */
void fopen_ok(void) { FILE*f=fopen("a","r");if(f)fclose(f); } /* SAFE */
void fclose_null(void) { fclose(fopen("a","r")); } /* BUG */
void fopen_bad(void) { char p[1]={'a'};fopen(p,"r"); } /* BUG */
void fgetc_ret(void) { int t[4]={0};t[fgetc(stdin)&7]=1; } /* BUG */
void getc_ret(void) { int t[4]={0};t[getc(stdin)&7]=1; } /* BUG */
void feof_ret(void) { int t[1]={0};t[!!feof(stdin)]=1; } /* BUG */
void ferror_ret(void) { int t[1]={0};t[!!ferror(stdin)]=1; } /* BUG */
void fflush_ret(void) { int t[1]={0};t[!!fflush(stdout)]=1; } /* BUG */
void strerror_ok(void) { char*s=strerror(2);s[0];s[63]; } /* SAFE */
void strerror_content(void) { int t[4]={0};t[strerror(2)[0]&7]=1; } /* BUG */
void strerror_far(void) { strerror(2)[64]; } /* BUG */
void time_ok(void) { time_t t;time(&t);time(0); } /* SAFE */
void time_val(void) { int a[4]={0};time_t t=0;time(&t);a[t&7]=1; } /* BUG */
void time_ptr(void) { char c[2];time((time_t*)c); } /* BUG */
void isspace_neg(void) { char c=ndc();isspace(c); } /* SAFE */
void isalpha_big(void) { isalpha(nd()); } /* BUG */
void isx_ret(void) { int t[1]={0};t[!!isxdigit('5')]=1; } /* BUG */
void sscanf_hex(void) { unsigned d;sscanf("0f","%02x",&d); } /* SAFE */
void sscanf_w(void) { char a[4];sscanf("abc","%3s",a); } /* SAFE */
void sscanf_wbad(void) { char a[3];sscanf("abc","%3s",a); } /* BUG */
void sscanf_c(void) { char c;sscanf("a","%c",&c); } /* BUG */
void sscanf_lg(void) { double d;sscanf("1","%lg",&d); } /* SAFE */
void sscanf_f(void) { char f[2];sscanf("1","%f",(float*)f); } /* BUG */
void sscanf_h(void) { short h;sscanf("1","%hd",&h); } /* SAFE */
void sscanf_l(void) { int h;sscanf("1","%ld",(long*)&h); } /* BUG */
void sscanf_skip(void) { int h;sscanf("1 2","%*d%d",&h); } /* SAFE */
void fscanf_val(void) { int d=0,t[4]={0};fscanf(stdin,"%d",&d);t[d]=1; } /* BUG */
void fscanf_ptr(void) { fscanf(stdin,"%d",(int*)0); } /* BUG */
void scanf_val(void) { int d=0,t[4]={0};scanf("%d",&d);t[d]=1; } /* BUG */
void scanf_str(void) { char a[9];scanf("%s",a); } /* OOB */
void fscanf_ok(void) { int d;fscanf(stdin,"%d",&d); } /* SAFE */
void swscanf_ok(void) { int d;swscanf(L"1",L"%02x",&d); } /* SAFE */
void swscanf_ptr(void) { swscanf(L"1",L"%d",(int*)0); } /* BUG */
void swscanf_src(void) { int d;wchar_t s[1]={'1'};swscanf(s,L"%d",&d); } /* BUG */
void swscanf_val(void) { int d=0,t[4]={0};swscanf(L"9",L"%d",&d);t[d]=1; } /* BUG */
void strpbrk_bad(void) { char a[2]={'a','b'};strpbrk(a,"z"); } /* BUG */
void strpbrk_ok(void) { char a[3]="ab";*strpbrk(a,"b")=0; } /* SAFE */
void strcasecmp_bad(void) { char a[2]={'a','b'};strcasecmp(a,"abc"); } /* BUG */
void strcasecmp_ok(void) { strcasecmp("a","A"); } /* SAFE */
void wcscmp_bad(void) { wchar_t a[2]={'a','b'};wcscmp(a,L"abc"); } /* BUG */
void wcschr_bad(void) { wchar_t a[2]={'a','b'};wcschr(a,'z'); } /* BUG */
void wcschr_ok(void) { wcschr(L"ab",'z'); } /* SAFE */
void swprintf_bad(void) { wchar_t a[4];swprintf(a,5,L"%d",nd()); } /* BUG */
void swprintf_content(void) { int t[4]={0};wchar_t a[4]={0};swprintf(a,4,L"%d",nd());t[a[0]&7]=1; } /* BUG */
void sprintf_s(void) { char a[4];sprintf(a,"%s","abcd"); } /* BUG */
void sprintf_g(void) { char a[8];sprintf(a,"%1.15g",(double)nd()); } /* BUG */
void sprintf_ok(void) { char a[5];sprintf(a,"abcd"); } /* SAFE */
void sprintf_ret(void) { int t[2]={0};char a[40];t[sprintf(a,"%d",nd())]=1; } /* BUG */
void sprintf_g_ok(void) { char a[26];double d=nd()/3.0;sprintf(a,"%1.15g",d);a[22]; } /* SAFE */
void sprintf_g_len(void) { char a[22];sprintf(a,"%1.15g",(double)nd()); } /* BUG */
void sprintf_f(void) { char a[300];sprintf(a,"%f",(double)nd()); } /* BUG */
void sprintf_d_ok(void) { char a[12];sprintf(a,"%d",nd()); } /* SAFE */
void sprintf_d_bad(void) { char a[11];sprintf(a,"%d",nd()); } /* BUG */
void sprintf_sun(void) { char s[2]={'a','b'},a[40];sprintf(a,"%s",s); } /* BUG */
void snprintf_sun(void) { char s[2]={'a','b'},a[4];snprintf(a,4,"%s",s); } /* BUG */
void snprintf_prec(void) { char s[2]={'a','b'},a[4];snprintf(a,4,"%.*s",2,s); } /* SAFE */
void snprintf_precbad(void) { char s[2]={'a','b'},a[4];snprintf(a,4,"%.3s",s); } /* BUG */
void sprintf_wid(void) { char a[5];sprintf(a,"%5d",1); } /* BUG */
void sprintf_x_ok(void) { char a[8];sprintf(a,"u%04x",(unsigned)ndc()&255); } /* BUG */
void sprintf_x2(void) { char a[12];sprintf(a,"u%04x",(unsigned)nd()); } /* SAFE */
void sprintf_n(void) { int n;char a[9];sprintf(a,"a%n",&n); } /* BUG */
void sprintf_retok(void) { char a[12];int n=sprintf(a,"%d",nd());if(n>=0)a[n]=0; } /* SAFE */
void snprintf_term(void) { char a[4];snprintf(a,4,"%d",nd());strlen(a); } /* SAFE */
void atof_ok(void) { atof("1"); } /* SAFE */
void strtof_bad(void) { char s[1]={'1'};strtof(s,0); } /* BUG */
void snprintf_null(void) { snprintf(0,0,"%d",nd()); } /* SAFE */
void strtok_val(void) { char a[4]="a,b";char*p=strtok(a,",");p[4]; } /* BUG */
void wcslen_val(void) { int t[2]={0};t[wcslen(L"ab")]=1; } /* BUG */
void rand_val(void) { int t[4]={0};t[rand()&7]=1; } /* BUG */
void getchar_val(void) { int t[4]={0};t[getchar()&7]=1; } /* BUG */
void toupper_val(void) { int t[70]={0};t[toupper('z')]=1; } /* BUG */
void isnan_val(void) { int t[1]={0};double x=nd()/1.0;t[!isnan(x)]=1; } /* BUG */
void isinf_val(void) { int t[1]={0};double x=nd()/1.0;t[!isinf(x)]=1; } /* BUG */
static void vsn_7(const char *f, ...) { char a[4]; va_list v; va_start(v, f); vsnprintf(a, 7, f, v); va_end(v); } /* BUG */
static void vsn_4(const char *f, ...) { char a[4]; va_list v; va_start(v, f); vsnprintf(a, 4, f, v); va_end(v); } /* OPEN: safe, but variable arguments are trusted only from main */
void call_vsn_7(void) { vsn_7("%d", 1); }
void call_vsn_4(void) { vsn_4("%d", 1); }
void format_n(void) { int n = 0, t[4] = {0}; printf("123456789%n", &n); t[n] = 1; } /* BUG */
void format_arg(const char *f) { int n = 0, t[4] = {0}; printf(f, &n); t[n] = 1; } /* BUG */
void localeconv_val(void) { int t[4]={0};t[localeconv()->decimal_point[0]&7]=1; } /* BUG */
void localeconv_ok(void) { char c=localeconv()->decimal_point[0]; } /* SAFE */
void localeconv_empty(void) { char a[2]={0};a[2-(localeconv()->decimal_point[0]!=0)]=1; } /* SAFE */
void localeconv_sep(void) { char a[2]={0};a[2-(localeconv()->thousands_sep[0]!=0)]=1; } /* BUG */
void localeconv_term(void) { strlen(localeconv()->grouping); } /* SAFE */
void localeconv_past(void) { char c=localeconv()->decimal_point[16]; } /* BUG */
void localeconv_flag(void) { int t[4]={0};t[localeconv()->frac_digits&7]=1; } /* BUG */
void tolower_loc_ok(unsigned char c) { int v=(*__ctype_tolower_loc())[c]; } /* SAFE */
void tolower_loc_low(signed char c) { int v=(*__ctype_tolower_loc())[c]; } /* SAFE */
void tolower_loc_bad(int c) { int v=(*__ctype_tolower_loc())[c]; } /* BUG */
void toupper_loc_past(void) { int v=(*__ctype_toupper_loc())[256]; } /* BUG */
void toupper_loc_val(void) { int t[70]={0};t[(*__ctype_toupper_loc())['z']]=1; } /* BUG */
void tolower_ok(const char *s) { char b[2]="A";b[1]=(char)tolower((unsigned char)b[0]); } /* SAFE */
void tolower_arg(void) { char b[2]="Z";int t[100]={0};t[tolower((unsigned char)b[0])]=1; } /* BUG */
void constant_p_if(int c) { int t[2]={0};if(__builtin_constant_p(c))t[2]=1; } /* BUG */
void constant_p_else(int c) { int t[2]={0};if(!__builtin_constant_p(c))t[2]=1; } /* BUG */
void constant_p_ok(int c) { int t[2]={0};t[__builtin_constant_p(c)?1:0]=1; } /* SAFE */
void perror_bad(void) { char a[2]={'a','b'};perror(a); } /* BUG */
void perror_ok(void) { char a[3]="ab";char *p=0;perror(p);perror(a);a[2]=0; } /* SAFE */
void unlink_bad(void) { char a[2]={'a','b'};unlink(a); } /* BUG */
void unlink_null(void) { unlink(0); } /* BUG */
void unlink_ok(void) { char a[3]="ab";unlink(a);a[2]=0; } /* SAFE */
void lseek64_val(int f) { int t[4]={0};t[lseek64(f,0,SEEK_END)&7]=1; } /* BUG */
void fileno_val(FILE *f) { int t[4]={0};t[fileno(f)&7]=1; } /* BUG */
