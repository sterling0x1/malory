/* A disposable child process with an executable-global root pointer. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/prctl.h>

struct Player { volatile int hp; volatile int max_hp; };
static struct Player *volatile game_player;

int main(void) {
    (void)prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    game_player = malloc(sizeof(*game_player));
    if (!game_player) return 1;
    game_player->hp = 1766;
    game_player->max_hp = 1797;
    printf("%p %p\n", (void *)&game_player->hp, (void *)&game_player);
    fflush(stdout);
    for (;;) sleep(1);
}
