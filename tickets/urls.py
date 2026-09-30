from django.urls import path
from . import views
urlpatterns = [
    path("", views.ticket_list, name="ticket_list"),
    path("tickets/new/", views.ticket_create, name="ticket_create"),
    path("tickets/<int:pk>/", views.ticket_detail, name="ticket_detail"),
    path("tickets/<int:pk>/comments/", views.comment_create, name="comment_create"),
    path("tickets/<int:pk>/status/", views.status_change, name="status_change"),
    path("staff/", views.admin_overview, name="admin_overview"),
]
