from datetime import timedelta

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.db import models
from django.utils import timezone


class PasswordResetOTP(models.Model):
    """Stores time-limited, hashed one-time passcodes for password recovery."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='password_reset_otps',
    )
    code_hash = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    is_used = models.BooleanField(default=False)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'OTP for {self.user.username} (expires {self.expires_at:%Y-%m-%d %H:%M})'

    @classmethod
    def create_for_user(cls, user, raw_code, ttl_minutes=10):
        """Invalidate prior unused OTPs and store a new hashed OTP for the user."""
        cls.objects.filter(user=user, is_used=False).update(is_used=True)
        return cls.objects.create(
            user=user,
            code_hash=make_password(raw_code),
            expires_at=timezone.now() + timedelta(minutes=ttl_minutes),
        )

    def verify_code(self, raw_code):
        """Return True when the OTP is unused, unexpired, and matches raw_code."""
        if self.is_used or timezone.now() > self.expires_at:
            return False
        return check_password(raw_code, self.code_hash)
