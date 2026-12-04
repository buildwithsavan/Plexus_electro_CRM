from django.contrib import admin

from .models import PasswordResetOTP


@admin.register(PasswordResetOTP)
class PasswordResetOTPAdmin(admin.ModelAdmin):
    list_display = ('user', 'created_at', 'expires_at', 'is_used')
    list_filter = ('is_used',)
    search_fields = ('user__username', 'user__email')
    readonly_fields = ('user', 'code_hash', 'created_at', 'expires_at')
