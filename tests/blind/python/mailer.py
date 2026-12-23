import os
import smtplib
import subprocess
from email.message import EmailMessage
from jinja2 import Environment, FileSystemLoader

SMTP_HOST = "smtp.example.com"
SMTP_USER = "noreply@example.com"
SMTP_PASSWORD = "Tg4!pWz8rNq2#Lm"
ENV = Environment(loader=FileSystemLoader("templates"), autoescape=True)


class Mailer:
    sender = SMTP_USER

    def send(self, to, subject, context):
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to
        message["Subject"] = subject
        body = ENV.get_template("notice.html").render(**context)
        message.set_content(body, subtype="html")
        with smtplib.SMTP_SSL(SMTP_HOST) as server:
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(message)

    def send_via_sendmail(self, to, text):
        line = "/usr/sbin/sendmail " + to
        with os.popen(line, "w") as pipe:
            pipe.write(text)

    def queue_length(self):
        return subprocess.check_output("mailq | tail -n 1", shell=True)

    def attach_text(self, folder, filename):
        with open(os.path.join("attachments", filename)) as fh:
            return fh.read()
