#!/usr/bin/env python3
"""Keep a home DNS record up to date."""
import json
import os
import subprocess
import sys
import urllib.request

ZONE = "home.example.net"
API_TOKEN = "Lm4-Qd81xPz0-Rv62Ky"
TOKEN_URL = "https://dns.example.net/token"


def current_ip():
    with urllib.request.urlopen("https://ip.example.net", timeout=5) as reply:
        return reply.read().decode().strip()


def notify(message):
    subprocess.run("echo '%s' | wall" % message, shell=True)


def apply_record(ip):
    key_file = os.environ.get("NSUPDATE_KEY", "/etc/nsupdate.key")
    script = f"update add {ZONE} 300 A {ip}\nsend\n"
    subprocess.run(["nsupdate", "-k", key_file], input=script, text=True)


def flush():
    os.system("resolvectl flush-caches")


def check_record(ip):
    answer = os.popen(f"dig +short {ZONE} @{ip}").read()
    return answer.strip()


def main():
    ip = current_ip()
    if check_record(ip) != ip:
        apply_record(ip)
        flush()
        notify(json.dumps({"updated": ip, "host": sys.argv[1:]}))


if __name__ == "__main__":
    main()
