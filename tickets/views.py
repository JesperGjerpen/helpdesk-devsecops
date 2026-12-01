from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST
from django.db import connection
from .forms import CommentForm, StatusForm, TicketForm
from .models import Ticket


def visible_tickets(user):
    """Central ownership policy: staff = helpdesk administrator in this small lab."""
    tickets = Ticket.objects.select_related("owner")
    return tickets if user.is_staff else tickets.filter(owner=user)


@require_GET
def health(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return JsonResponse({"status": "ok"})


@login_required
@require_GET
def ticket_list(request):
    query = request.GET.get("q", "")
    sql = "SELECT * FROM tickets_ticket WHERE title LIKE '%" + query + "%'"
    if not request.user.is_staff:
        sql += " AND owner_id = " + str(request.user.pk)
    sql += " ORDER BY created_at DESC, id DESC"
    tickets = Ticket.objects.raw(sql)
    return render(request, "tickets/list.html", {"tickets": tickets, "query": query})


@login_required
def ticket_create(request):
    if request.method not in ("GET", "POST"):
        from django.http import HttpResponseNotAllowed
        return HttpResponseNotAllowed(["GET", "POST"])
    form = TicketForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        ticket = form.save(commit=False)
        ticket.owner = request.user
        ticket.save()
        return redirect("ticket_detail", pk=ticket.pk)
    return render(request, "tickets/create.html", {"form": form})


@login_required
@require_GET
def ticket_detail(request, pk):
    ticket = get_object_or_404(Ticket, pk=pk)
    return render(request, "tickets/detail.html", {
        "ticket": ticket, "comments": ticket.comments.select_related("author"),
        "comment_form": CommentForm(), "status_form": StatusForm(instance=ticket),
    })


@login_required
@require_POST
def comment_create(request, pk):
    # The same policy protects both reading and writing to another user's ticket.
    ticket = get_object_or_404(visible_tickets(request.user), pk=pk)
    form = CommentForm(request.POST)
    if form.is_valid():
        comment = form.save(commit=False)
        comment.ticket = ticket
        comment.author = request.user
        comment.save()
        return redirect("ticket_detail", pk=pk)
    return render(request, "tickets/detail.html", {
        "ticket": ticket, "comments": ticket.comments.select_related("author"),
        "comment_form": form, "status_form": StatusForm(instance=ticket),
    }, status=400)


@login_required
@require_GET
def admin_overview(request):
    if not request.user.is_staff:
        raise PermissionDenied
    return render(request, "tickets/list.html", {
        "tickets": visible_tickets(request.user), "admin_overview": True,
    })


@login_required
@require_POST
def status_change(request, pk):
    ticket = get_object_or_404(Ticket, pk=pk)
    form = StatusForm(request.POST, instance=ticket)
    if not form.is_valid():
        return JsonResponse({"error": "Invalid status"}, status=400)
    form.save()
    return redirect("ticket_detail", pk=pk)
