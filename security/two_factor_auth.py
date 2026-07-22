import time

from django.core.cache import cache
from django.core.mail import send_mail
from django_otp.plugins.otp_email.models import EmailDevice

OTP_VALIDITY_PERIOD = 300  # 5 minutes
OTP_ATTEMPT_LIMIT = 3


def _cache_key(user):
    return f"otp:{user.pk}"


def generate_otp(user):
    """
    Generates a 6-digit OTP and sends it via email. Resets the attempt
    counter for this user in the cache.
    """
    email_device, created = EmailDevice.objects.get_or_create(user=user, name="default")
    # generate_token sets both the token and its expiry (valid_until);
    # setting .token alone leaves valid_until in the past, so verify_token
    # would never succeed.
    email_device.generate_token(valid_secs=OTP_VALIDITY_PERIOD)
    otp = email_device.token

    send_mail(
        "Your 2FA Code",
        f"Your One-Time Password (OTP) is {otp}. Do not share this code with anyone.",
        "noreply@yourdomain.com",
        [user.email],
        fail_silently=False,
    )

    cache.set(
        _cache_key(user),
        {"attempts": 0, "timestamp": time.time()},
        timeout=OTP_VALIDITY_PERIOD,
    )
    return otp


def verify_otp(user, otp):
    """
    Verifies the OTP entered by the user, throttling attempts via the
    cache so state survives across workers/restarts.
    """
    key = _cache_key(user)
    state = cache.get(key)

    if state is None:
        return False  # never generated, or already expired out of cache

    elapsed = time.time() - state["timestamp"]
    if elapsed > OTP_VALIDITY_PERIOD:
        cache.delete(key)
        return False  # OTP expired

    if state["attempts"] >= OTP_ATTEMPT_LIMIT:
        return False  # too many attempts

    try:
        email_device = EmailDevice.objects.get(user=user, name="default")
    except EmailDevice.DoesNotExist:
        return False

    if email_device.verify_token(otp):
        cache.delete(key)
        return True

    state["attempts"] += 1
    remaining = max(OTP_VALIDITY_PERIOD - elapsed, 1)
    cache.set(key, state, timeout=remaining)
    return False
