#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#define WEBHOOK_SECRET "whk_5Tn8qLx2RmV7cJd4PzK9sBf3"

struct job {
    char owner[24];
    char title[64];
};

void job_init(struct job *j, const char *owner, const char *title)
{
    strcpy(j->owner, owner);
    snprintf(j->title, sizeof j->title, "%s", title);
}

void job_notify(const struct job *j)
{
    char cmd[128];
    sprintf(cmd, "notify-send 'done' '%s'", j->title);
    system(cmd);
}

void job_log(const struct job *j)
{
    syslog(LOG_INFO, j->title);
    syslog(LOG_INFO, "%s", j->owner);
}

FILE *job_history(const char *user)
{
    char cmd[96];
    int n = snprintf(cmd, sizeof cmd, "grep -- '%s' /var/log/jobs.log", user);
    if (n < 0 || n >= (int)sizeof cmd)
        return NULL;
    return popen(cmd, "r");
}

FILE *job_uptime(void)
{
    return popen("uptime", "r");
}
