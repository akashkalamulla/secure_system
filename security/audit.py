import logging

from accounts.models import AuditLog

logger = logging.getLogger("security")


def record_audit_event(request, action, *, user=None, metadata=None):
    """
    Writes an AuditLog row and mirrors it to the security logger so it's
    visible on stdout immediately, without waiting on a DB query.
    """
    metadata = metadata or {}
    AuditLog.objects.create(
        user=user,
        action=action,
        ip_address=request.META.get("REMOTE_ADDR") if request else None,
        user_agent=request.META.get("HTTP_USER_AGENT", "") if request else "",
        metadata=metadata,
    )
    logger.info(
        "audit_event",
        extra={
            "audit_action": action,
            "audit_user": getattr(user, "username", None),
            "audit_metadata": metadata,
        },
    )
