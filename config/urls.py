from django.urls import include, path
from django.contrib.auth.views import LoginView, LogoutView
from tickets.views import health

urlpatterns = [
    path("login/", LoginView.as_view(template_name="registration/login.html"), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("healthz/", health, name="health"),
    path("", include("tickets.urls")),
]
