from rest_framework import mixins, viewsets
from rest_framework.generics import RetrieveAPIView
from rest_framework.permissions import IsAuthenticated

from accounts.models import AuditLog, CustomUser
from accounts.permissions import IsAdmin
from accounts.serializers import AuditLogSerializer, UserCreateSerializer, UserSerializer
from security.audit import record_audit_event


class MeView(RetrieveAPIView):
    """GET /api/me/ -- the requesting user's own record, any role."""

    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated]

    def get_object(self):
        return self.request.user


class UserViewSet(
    mixins.ListModelMixin,
    mixins.CreateModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    """
    /api/users/ -- admin-only. List, create (with role), retrieve, update.
    No destroy: deleting a user is a template-view-only action for now.
    """

    queryset = CustomUser.objects.all().order_by("username")
    permission_classes = [IsAdmin]

    def get_serializer_class(self):
        if self.action == "create":
            return UserCreateSerializer
        return UserSerializer

    def perform_update(self, serializer):
        old_role = serializer.instance.role
        user = serializer.save()
        if user.role != old_role:
            record_audit_event(
                self.request,
                "role_change",
                user=self.request.user,
                metadata={
                    "target_user": user.username,
                    "old_role": old_role,
                    "new_role": user.role,
                    "via": "api",
                },
            )


class AuditLogViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """
    /api/audit-logs/ -- admin-only, read-only. Filter with ?user=<username>,
    ?action=<action>, ?date_from=YYYY-MM-DD, ?date_to=YYYY-MM-DD.
    """

    serializer_class = AuditLogSerializer
    permission_classes = [IsAdmin]
    queryset = AuditLog.objects.select_related("user").all()

    def get_queryset(self):
        qs = super().get_queryset()
        params = self.request.query_params

        username = params.get("user")
        if username:
            qs = qs.filter(user__username=username)

        action = params.get("action")
        if action:
            qs = qs.filter(action=action)

        date_from = params.get("date_from")
        if date_from:
            qs = qs.filter(timestamp__date__gte=date_from)

        date_to = params.get("date_to")
        if date_to:
            qs = qs.filter(timestamp__date__lte=date_to)

        return qs
