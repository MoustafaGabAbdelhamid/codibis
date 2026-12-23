import logging
from pathlib import Path

from django.db import connection
from django.http import FileResponse, HttpResponse, JsonResponse
from django.utils.html import escape

from .models import Report

log = logging.getLogger(__name__)
REPORTS = Path("/srv/reports")


def run_report(where_sql):
    with connection.cursor() as cur:
        cur.execute("SELECT region, total FROM report_rows WHERE " + where_sql)
        return cur.fetchall()


def region_report(request):
    region = request.GET.get("region", "")
    return JsonResponse({"rows": run_report(f"region = '{region}'")})


def top_rows(request):
    rows = Report.objects.raw("SELECT * FROM report_rows ORDER BY %s" % request.GET["sort"])
    return JsonResponse({"ids": [r.id for r in rows]})


def download(request):
    kind = request.GET.get("kind", "csv")
    month = request.GET.get("month", "01")
    return FileResponse((REPORTS / month / f"summary.{kind}").open("rb"))


def archive(request):
    year = request.GET.get("year", "")
    if not year.isdecimal():
        return HttpResponse("bad year", status=400)
    return FileResponse((REPORTS / year / "all.zip").open("rb"))


def formula(request):
    expression = request.GET.get("expr", "0")
    total = eval(f"sum([{expression}])")
    return HttpResponse(escape(total))


def preview(request):
    heading = request.GET.get("heading", "Report")
    response = HttpResponse()
    response.write("<h1>%s</h1>" % heading)
    return response


def stored(request):
    name = request.GET.get("name", "")
    log.info("reading %s", name)
    with open(REPORTS / "saved" / name, encoding="utf-8") as handle:
        return HttpResponse(handle.read(), content_type="text/plain")
