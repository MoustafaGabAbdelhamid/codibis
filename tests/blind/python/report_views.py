from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe


def sales_by_region(request):
    region = request.GET.get("region", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT month, total FROM sales WHERE region = %s", [region])
        data = cursor.fetchall()
    return JsonResponse({"rows": data})


def sales_by_year(request):
    year = request.GET.get("year", "2025")
    sql = "SELECT month, total FROM sales WHERE year = %s" % year
    with connection.cursor() as cursor:
        cursor.execute(sql)
        data = cursor.fetchall()
    return JsonResponse({"rows": data})


def banner(request):
    message = request.GET.get("msg", "")
    html = mark_safe("<div class='banner'>" + message + "</div>")
    return HttpResponse(html)


def banner_safe(request):
    message = request.GET.get("msg", "")
    return HttpResponse(format_html("<div>{}</div>", message))


def heading(request):
    title = escape(request.GET.get("title", "Report"))
    return HttpResponse(mark_safe(f"<h1>{title}</h1>"))


def not_found(request):
    path = request.path
    body = "<h1>Missing</h1><p>{}</p>".format(path)
    return HttpResponse(body, status=404)


def footer(request):
    return HttpResponse(mark_safe("<footer>Internal use only</footer>"))
