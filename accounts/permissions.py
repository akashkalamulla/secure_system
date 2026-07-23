from rest_framework.permissions import BasePermission


class HasRole(BasePermission):
    """Base class for role-gated DRF permissions; subclass and set `role`."""

    role = None
    message = "Your role does not have access to this resource."

    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.role == self.role
        )


class IsAdmin(HasRole):
    role = "admin"


class IsEmployee(HasRole):
    role = "employee"


class IsGuest(HasRole):
    role = "guest"
