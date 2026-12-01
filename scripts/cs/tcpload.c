// Test traffic helper for the Athena crash repro. No app code touched.
// sink <ip> <port> <rd_bytes> <rd_ms>      : slow reader, reads rd_bytes per conn every rd_ms
// upl  <ip> <port> <nconn> <chunk> <gap_us>: keeps nconn connections, writes small non-zero chunks, reconnects on error
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
static struct sockaddr_in sa;
static int nb(int f){return fcntl(f,F_SETFL,fcntl(f,F_GETFL)|O_NONBLOCK);}
static long now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000+t.tv_nsec/1000000;}
static void sink(int rd,int ms){
  int l=socket(AF_INET,SOCK_STREAM,0),o=1,rb=4096; setsockopt(l,SOL_SOCKET,SO_REUSEADDR,&o,sizeof o); setsockopt(l,SOL_SOCKET,SO_RCVBUF,&rb,sizeof rb);
  if(bind(l,(void*)&sa,sizeof sa)||listen(l,1024)){perror("bind");exit(1);} nb(l);
  static int c[4096]; int n=0; static char b[65536]; long acc=0,tot=0,last=now();
  for(;;){ int f; while((f=accept(l,0,0))>=0){ if(n<4096){nb(f);c[n++]=f;acc++;} else close(f);} 
    for(int i=0;i<n;){ ssize_t r=read(c[i],b,rd); if(r>0)tot+=r; if(r==0||(r<0&&errno!=EAGAIN)){close(c[i]);c[i]=c[--n];continue;} i++; }
    usleep(ms*1000);
    if(now()-last>5000){printf("sink conns=%d accepted=%ld bytes=%ld\n",n,acc,tot);fflush(stdout);last=now();}
  }
}
static int conn(){int f=socket(AF_INET,SOCK_STREAM,0),o=1;setsockopt(f,IPPROTO_TCP,TCP_NODELAY,&o,sizeof o);nb(f);connect(f,(void*)&sa,sizeof sa);return f;}
static void upl(int n,int ch,int gap){
  signal(SIGPIPE,SIG_IGN); int *c=calloc(n,sizeof(int)); char *b=malloc(ch); memset(b,0x41,ch);
  for(int i=0;i<n;i++)c[i]=conn(); long w=0,rc=0,last=now();
  for(;;){ for(int i=0;i<n;i++){ ssize_t r=write(c[i],b,ch); if(r>0)w+=r; else if(errno!=EAGAIN&&errno!=EINPROGRESS&&errno!=EALREADY&&errno!=ENOTCONN){close(c[i]);c[i]=conn();rc++;} }
    if(gap)usleep(gap);
    if(now()-last>5000){printf("upl wrote=%ld reconnects=%ld\n",w,rc);fflush(stdout);last=now();}
  }
}
int main(int ac,char**av){ if(ac<6)return 2; sa.sin_family=AF_INET; sa.sin_addr.s_addr=inet_addr(av[2]); sa.sin_port=htons(atoi(av[3]));
  if(!strcmp(av[1],"sink"))sink(atoi(av[4]),atoi(av[5])); else upl(atoi(av[4]),atoi(av[5]),ac>6?atoi(av[6]):0); return 0; }
