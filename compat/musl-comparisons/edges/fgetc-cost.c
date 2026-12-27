#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <time.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <pthread.h>
static void*w(void*p){return p;}
/* CPU nanoseconds for one fgetc, the least of several passes. */
static double byte_cost(const char *path)
{
    enum { PASSES = 9, BYTES = 65536 };
    static char content[BYTES];
    double best = -1;
    FILE *stream = fopen(path, "w+");
    if (stream == NULL || fwrite(content, 1, BYTES, stream) != BYTES)
        return -1;
    for (int pass = 0; pass != PASSES; ++pass) {
        struct timespec before, after;
        rewind(stream);
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &before);
        for (int index = 0; index != BYTES; ++index)
            if (fgetc(stream) != 0)
                return -1;
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &after);
        double cost = ((after.tv_sec - before.tv_sec) * 1e9 + after.tv_nsec - before.tv_nsec) / BYTES;
        if (best < 0 || cost < best)
            best = cost;
    }
    return fclose(stream) == 0 && unlink(path) == 0 ? best : -1;
}


int main(int c,char**v){int n=atoi(v[1]);int bad=0;double worst=0,lo=9e9,hi=0,tl=9e9,th=0;char p[64];snprintf(p,64,"/tmp/bc%d",getpid());
 for(int i=0;i<n;i++){ pid_t q; int f[2]; pipe(f); if(!(q=fork())){ double r[2]; r[0]=byte_cost(p); pthread_t t; pthread_create(&t,0,w,0); pthread_join(t,0); r[1]=byte_cost(p); write(f[1],r,sizeof r); _exit(0);} double r[2]; read(f[0],r,sizeof r); close(f[0]);close(f[1]); int st; waitpid(q,&st,0);
  double R=r[0]/r[1]; if(R>.75)bad++; if(R>worst)worst=R; if(r[0]<lo)lo=r[0]; if(r[0]>hi)hi=r[0]; if(r[1]<tl)tl=r[1]; if(r[1]>th)th=r[1];}
 printf("runs %d alone %.2f..%.2f threaded %.2f..%.2f worst ratio %.2f failing %d\n",n,lo,hi,tl,th,worst,bad);}
