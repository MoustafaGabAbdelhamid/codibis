#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char WIFI_SSID[] = "greenhouse";
static const char WIFI_PASS[] = "Tomato!Farm#2024x";
static const char MQTT_TOKEN[] = "YOUR_TOKEN_HERE";

static char last_topic[32];

void on_message(const char *topic, const uint8_t *payload, unsigned int length)
{
    char text[24];
    char out[96];

    strncpy(last_topic, topic, sizeof(last_topic) - 1);
    memcpy(text, payload, length);
    text[length] = '\0';

    if (strcmp(topic, "node/cmd") == 0) {
        snprintf(out, sizeof(out), "/usr/bin/actuate %s", text);
        system(out);
    } else if (strcmp(topic, "node/print") == 0) {
        printf(text);
    }
}

void report(float temperature, int humidity)
{
    char json[64];
    snprintf(json, sizeof json, "{\"t\":%.1f,\"h\":%d}", temperature, humidity);
    puts(json);
}
