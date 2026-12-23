"""Pattern behind CVE-2017-18342 (PyYAML before 5.1).

yaml.load() on untrusted text could run code. Our own small example of the
pattern, not code from the project.
"""

import yaml


def read_playlist(upload):
    text = upload.stream.read()
    playlist = yaml.load(text)
    return playlist["songs"]
