from django.contrib.auth import get_user_model
from django.contrib.auth.models import User
from django.contrib.auth.signals import user_login_failed
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.core.mail import send_mail

from axes.signals import user_locked_out

from security.audit import record_audit_event


@receiver(post_save, sender=User)
def send_welcome_email(sender, instance, created, **kwargs):
    if created:
        send_mail(
            'Welcome to Secure System',
            'Dear {}, your account has been successfully created.'.format(instance.username),
            'admin@securesystem.com',
            [instance.email],
            fail_silently=False,
        )


@receiver(user_login_failed)
def audit_login_failure(sender, credentials, request=None, **kwargs):
    username = credentials.get("username")
    user = get_user_model().objects.filter(username=username).first() if username else None
    record_audit_event(
        request, "login_failure", user=user, metadata={"username": username}
    )


@receiver(user_locked_out)
def audit_lockout(sender, request=None, username=None, **kwargs):
    user = get_user_model().objects.filter(username=username).first() if username else None
    record_audit_event(request, "lockout", user=user, metadata={"username": username})
