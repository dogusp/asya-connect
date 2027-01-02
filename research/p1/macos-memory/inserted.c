// A library that somebody wants to have loaded into the victim.
#include <unistd.h>

__attribute__((constructor)) static void loaded(void) {
    static const char text[] = "INSERTED\n";
    write(STDOUT_FILENO, text, sizeof text - 1);
}
