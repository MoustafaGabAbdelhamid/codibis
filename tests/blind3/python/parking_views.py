from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils.html import escape, format_html


def _rows(sql, params=None):
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return cursor.fetchall()


def permits(request):
    plate = request.GET.get("plate", "")
    sql = f"SELECT zone, expires FROM permits WHERE plate = '{plate}'"
    return JsonResponse({"permits": _rows(sql)})


def zones(request):
    city = request.GET.get("city", "")
    return JsonResponse({"zones": _rows("SELECT name FROM zones WHERE city = %s", [city])})


def fines(request):
    status = request.GET.get("status", "open")
    where = "status = '" + status + "'"
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, amount FROM fines WHERE " + where)
        return JsonResponse({"fines": cursor.fetchall()})


def receipt(request):
    holder = request.POST.get("holder", "")
    return HttpResponse("<p>Receipt for " + holder + "</p>")


def receipt_safe(request):
    holder = request.POST.get("holder", "")
    return HttpResponse("<p>Receipt for " + escape(holder) + "</p>")


def badge(request):
    colour = request.GET.get("colour", "blue")
    return HttpResponse(format_html('<span class="{}">permit</span>', colour))


def search_page(request):
    term = request.GET.get("q", "")
    return render(request, "search.html", {"term": term})


def redirect_link(request):
    target = escape(request.GET.get("back", "/"))
    return HttpResponse(f'<a href="{target}">Back</a>')


# Permit plates are normalised before they are stored.
def normalise(plate):
    return plate.replace(" ", "").upper()
