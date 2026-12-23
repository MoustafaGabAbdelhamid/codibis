from django.db import connection
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.utils.html import conditional_escape, format_html_join
from django.utils.safestring import mark_safe
from django.views import View
from django.views.decorators.http import require_GET


class PatientSearchView(View):
    base_sql = "SELECT id, surname, ward FROM patients"

    def get(self, request):
        rows = self.lookup(request.GET.get("surname", ""))
        return HttpResponse(format_html_join("", "<li>{} {} {}</li>", rows))

    def lookup(self, surname):
        clause = f" WHERE surname ILIKE '{surname}%'"
        with connection.cursor() as cur:
            cur.execute(self.base_sql + clause)
            return cur.fetchall()


class WardView(View):
    ordering = {"bed": "bed_no", "name": "surname"}

    def get(self, request, ward):
        order = self.ordering.get(request.GET.get("by"), "bed_no")
        with connection.cursor() as cur:
            cur.execute(f"SELECT surname FROM patients WHERE ward = %s ORDER BY {order}", [ward])
            names = [conditional_escape(r[0]) for r in cur.fetchall()]
        heading = f"<h2>Ward {ward}</h2>"
        return HttpResponse(heading + "<br>".join(names))


class NoteView(View):
    def post(self, request):
        note = request.POST.get("note", "")
        return HttpResponse(mark_safe(f"<blockquote>{note}</blockquote>"))

    def get(self, request):
        return HttpResponse(request.GET.get("echo", ""), content_type="text/plain")


@method_decorator(require_GET, name="dispatch")
class RoomView(View):
    ROOMS = ("A1", "A2", "B1")

    def get(self, request):
        number = int(request.GET.get("n", 0))
        if not 0 <= number < len(self.ROOMS):
            return HttpResponse(status=404)
        return HttpResponse(self.ROOMS[number])
