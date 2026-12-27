/* Library models on 32-bit code. No headers: the image has none for -m32.
 * One call per line; tags as in probes.c. */
typedef __SIZE_TYPE__ size_t;
typedef unsigned int socklen_t;
struct sockaddr;
void *malloc(size_t);
void *realloc(void *, size_t);
void free(void *);
int sscanf(const char *, const char *, ...);
int snprintf(char *, size_t, const char *, ...);
int sprintf(char *, const char *, ...);
int recv(int, void *, size_t, int);
int send(int, const void *, size_t, int);
int accept(int, struct sockaddr *, socklen_t *);

void grow(void) { char*p=malloc(4);if(p){char*q=realloc(p,8);if(q)q[7]=0;} } /* SAFE */
void grow_past(void) { char*p=malloc(4);if(p){char*q=realloc(p,8);if(q)q[8]=0;} } /* OOB */
void zero_read(unsigned n) { char*p=malloc(4);if(p){char*q=realloc(p,n);if(!q)p[0]=0;} } /* UAF */
void scan_int(const char *u) { int i;char s[]="12";sscanf(s,"%d",&i); } /* OPEN: variable arguments */
void scan_str(void) { char b[2];char s[]="123";sscanf(s,"%3s",b); } /* OOB */
void scan_wide(void) { long long v;char s[]="1";sscanf(s,"%lld",&v); } /* OPEN: variable arguments */
void scan_wide_bad(void) { int v[1];char s[]="1";sscanf(s,"%lld",(long long*)v); } /* OOB */
void print_wide(void) { char b[4];snprintf(b,4,"%lld %s",1LL,"x"); } /* OPEN: variable arguments */
void print_past(void) { char b[4];snprintf(b,5,"%d",12345); } /* OOB */
void print_long(void) { char b[3];sprintf(b,"%lld%s",1LL,"abc"); } /* OOB */
static int cells[4];
static int second(__builtin_va_list ap) { return cells[__builtin_va_arg(ap,int)]; } /* OOB */
static int first(int n, ...) { __builtin_va_list ap;__builtin_va_start(ap,n);int r=second(ap);__builtin_va_end(ap);return r; }
int main(void) { return first(1,7); }
void recv_fits(int s) { char b[4];recv(s,b,4,0); } /* SAFE */
void recv_past(int s) { char b[4];recv(s,b,5,0); } /* OOB */
void send_past(int s) { char b[4]={0};send(s,b,5,0); } /* OOB */
void accept_fits(int s) { char a[16];socklen_t n=16;accept(s,(struct sockaddr*)a,&n); } /* SAFE */
void accept_past(int s) { char a[16];socklen_t n=17;accept(s,(struct sockaddr*)a,&n); } /* OOB */
