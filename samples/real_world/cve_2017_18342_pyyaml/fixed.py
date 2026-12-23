"""The same function with the safe loader."""

import yaml


def read_playlist(upload):
    text = upload.stream.read()
    playlist = yaml.safe_load(text)
    return playlist["songs"]
