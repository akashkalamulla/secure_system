from django.urls import include, path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

from accounts.api_views import AuditLogViewSet, MeView, UserViewSet

router = DefaultRouter()
router.register("users", UserViewSet, basename="api-users")
router.register("audit-logs", AuditLogViewSet, basename="api-audit-logs")

urlpatterns = [
    path("me/", MeView.as_view(), name="api-me"),
    path("token/", obtain_auth_token, name="api-token"),
    path("", include(router.urls)),
]
