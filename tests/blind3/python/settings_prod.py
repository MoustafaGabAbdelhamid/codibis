"""Production settings for the club website."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEBUG = False

SECRET_KEY = "k7#m2!pQz9@vLx4$wRt8&bNc1^hJd6*sFg3(yUe5)aWo0"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "club",
        "USER": "club",
        "PASSWORD": "Saffron.Kite.2207",
    }
}

EMAIL_HOST_USER = os.environ.get("EMAIL_USER")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_PASSWORD")
PAYMENT_KEY = os.environ.get("PAYMENT_KEY", "replace-me")

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
]

SESSION_COOKIE_NAME = "club_session"
CSRF_HEADER_NAME = "HTTP_X_CSRFTOKEN"
AUTH_PASSWORD_VALIDATORS = []

LANGUAGE_CODE = "en-gb"
TIME_ZONE = "Africa/Cairo"
STATIC_URL = "/static/"
MEDIA_ROOT = BASE_DIR / "media"
