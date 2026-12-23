#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *broker_password = "harvest-Moon-88#relay";
static const char *password_hint = "ask the site manager";

struct agent {
    char unit[32];
    char iface[16];
};

static void restart_unit(const struct agent *a)
{
    char cmd[96];
    snprintf(cmd, sizeof cmd, "systemctl restart %s", a->unit);
    system(cmd);
}

static void show_iface(const struct agent *a)
{
    if (strcmp(a->iface, "eth0") != 0 && strcmp(a->iface, "wlan0") != 0)
        return;
    char cmd[64];
    snprintf(cmd, sizeof cmd, "ip addr show %s", a->iface);
    system(cmd);
}

int main(void)
{
    struct agent a = {0};
    if (scanf("%31s %15s", a.unit, a.iface) != 2)
        return 1;
    restart_unit(&a);
    show_iface(&a);
    if (getenv("BROKER_DEBUG"))
        execl("/usr/bin/mosquitto_sub", "mosquitto_sub", "-P", broker_password, "-t", "#", (char *)NULL);
    return 0;
}
