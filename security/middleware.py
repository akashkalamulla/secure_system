from django.utils.deprecation import MiddlewareMixin
import logging

logger = logging.getLogger("security")


class SecurityMiddleware(MiddlewareMixin):
    """
    Adds response headers Django doesn't set by default, and logs
    exceptions raised while handling a request. nosniff, X-Frame-Options,
    and SSL/HSTS are already handled by Django's built-in SecurityMiddleware
    plus the settings from Task 1.
    """

    def process_response(self, request, response):
        response.setdefault("Referrer-Policy", "same-origin")
        response.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        return response

    def process_exception(self, request, exception):
        logger.warning(f"Security Exception: {exception}")
