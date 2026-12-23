from django.conf import settings
from django.http import FileResponse, Http404, HttpResponse
from django.utils.html import escape
import os
import shutil

ALBUMS = ["family", "travel", "work"]


def photo(request):
    album = request.GET.get("album", "travel")
    name = request.GET.get("name", "")
    if album not in ALBUMS:
        raise Http404
    path = os.path.join(settings.MEDIA_ROOT, album, name)
    return FileResponse(open(path, "rb"))


def thumbnail(request):
    name = request.GET.get("name", "")
    root = os.path.realpath(settings.MEDIA_ROOT)
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, path]) != root:
        raise Http404
    return FileResponse(open(path, "rb"))


def cover(request):
    album = request.GET.get("album")
    if album in ALBUMS:
        return FileResponse(open(f"{settings.MEDIA_ROOT}/{album}/cover.jpg", "rb"))
    raise Http404


def delete_album(request):
    album = request.POST["album"]
    shutil.rmtree(os.path.join(settings.MEDIA_ROOT, album))
    return HttpResponse("removed " + escape(album))


def caption(request):
    text = request.GET.get("text", "")
    parts = ["<figure>", "<figcaption>"]
    parts.append(text)
    parts.append("</figcaption></figure>")
    page = "".join(parts)
    return HttpResponse(page)


def slide(request):
    names = os.listdir(settings.MEDIA_ROOT)
    position = int(request.GET.get("pos", 0))
    return HttpResponse(escape(names[position]))
