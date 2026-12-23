#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

static volatile sig_atomic_t reload;
static char hook[256];

static void on_hup(int sig)
{
    (void)sig;
    reload = 1;
}

static void on_term(int sig)
{
    static const char msg[] = "terminating\n";
    (void)sig;
    write(STDERR_FILENO, msg, sizeof msg - 1);
    _exit(0);
}

int main(int argc, char **argv)
{
    signal(SIGHUP, on_hup);
    signal(SIGTERM, on_term);
    const char *label = argc > 1 ? argv[1] : "watch";
    const char *env = getenv("RELOAD_HOOK");
    if (env)
        snprintf(hook, sizeof hook, "%s", env);
    for (;;) {
        pause();
        if (!reload)
            continue;
        reload = 0;
        syslog(LOG_NOTICE, label);
        syslog(LOG_NOTICE, "reload for %s", label);
        if (hook[0])
            system(hook);
        system("logger reload-finished");
    }
}
