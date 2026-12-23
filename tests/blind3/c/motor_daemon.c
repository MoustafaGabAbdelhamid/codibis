#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#define LINE_SIZE 128

static void apply_speed(int speed)
{
    char cmd[64];
    snprintf(cmd, sizeof cmd, "gpio pwm 1 %d", speed);
    system(cmd);
}

static void run_script(const char *name)
{
    char cmd[LINE_SIZE + 32];
    snprintf(cmd, sizeof cmd, "/opt/motor/%s.sh", name);
    system(cmd);
}

static void note(const char *text)
{
    syslog(LOG_INFO, text);
}

int main(void)
{
    char line[LINE_SIZE];
    openlog("motor", LOG_PID, LOG_DAEMON);
    FILE *pipe_in = fopen("/run/motor.ctl", "r");
    if (!pipe_in)
        return 1;
    while (fgets(line, sizeof line, pipe_in)) {
        line[strcspn(line, "\n")] = '\0';
        if (strncmp(line, "speed ", 6) == 0)
            apply_speed(atoi(line + 6));
        else if (strncmp(line, "script ", 7) == 0)
            run_script(line + 7);
        else if (strncmp(line, "note ", 5) == 0)
            note(line + 5);
        else if (strcmp(line, "stop") == 0)
            system("gpio pwm 1 0");
        else
            syslog(LOG_WARNING, "unknown command: %s", line);
    }
    fclose(pipe_in);
    return 0;
}
