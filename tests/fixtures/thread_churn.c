#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
volatile unsigned counter[64];
static void *worker(void *a) { for (int i = 0; i < 2000; i++) counter[0]++; usleep(1000); return 0; }
int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 10;
    printf("ready %p\n", (void *)counter); fflush(stdout);
    time_t end = time(0) + secs;
    while (time(0) < end) {                    /* thread churn, like a game creating workers */
        pthread_t t; pthread_create(&t, 0, worker, 0); pthread_join(t, 0);
        counter[1]++;
    }
    printf("exiting\n"); fflush(stdout);
    return 0;
}
