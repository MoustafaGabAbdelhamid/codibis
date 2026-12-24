from django.db import connection
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

SORTABLE = ("name", "joined", "city")


def safe_column(name):
    if name in SORTABLE:
        return name
    return "name"


def members_sorted(order):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT id, name FROM members ORDER BY {order}")
        return cursor.fetchall()


def members_in(city):
    with connection.cursor() as cursor:
        cursor.execute("SELECT id FROM members WHERE city = '{}'".format(city))
        return cursor.fetchall()


def index(request):
    order = safe_column(request.GET.get("order", "name"))
    return JsonResponse({"members": members_sorted(order)})


def by_city(request):
    return JsonResponse({"members": members_in(request.GET["city"])})


def finish(request):
    target = request.GET.get("next", "/")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        return HttpResponseRedirect(target)
    return redirect("/")


def leave(request):
    return HttpResponseRedirect(request.GET.get("to", "/"))


def profile(request, member_id):
    return redirect("member-profile", member_id=member_id)
