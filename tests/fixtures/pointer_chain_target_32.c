/* 32-bit pointer slot in a 64-bit host process, modelling WoW64 memory. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/prctl.h>

static volatile uint32_t game_player_pointer;

int main(void) {
    (void)prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    volatile uint32_t *hp = malloc(sizeof(*hp));
    if (!hp || (uintptr_t)hp > UINT32_MAX) return 1;
    *hp = 987;
    game_player_pointer = (uint32_t)(uintptr_t)hp;
    printf("%p %p\n", (void *)hp, (void *)&game_player_pointer);
    fflush(stdout);
    for (;;) sleep(1);
}
