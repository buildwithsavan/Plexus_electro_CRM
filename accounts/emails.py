from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string


def send_templated_email(subject, template_base, context, recipient_list):
    """Send a styled HTML email with a matching plain-text fallback."""
    text_body = render_to_string(f'emails/{template_base}.txt', context)
    html_body = render_to_string(f'emails/{template_base}.html', context)

    return send_mail(
        subject=subject,
        message=text_body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=recipient_list,
        html_message=html_body,
        fail_silently=False,
    )


def send_password_reset_otp_email(user, otp_code, ttl_minutes=10):
    """Send a project-formatted OTP email for password recovery."""
    context = {
        'recipient_name': user.first_name or user.username,
        'user_email': user.email,
        'otp_code': otp_code,
        'ttl_minutes': ttl_minutes,
    }
    return send_templated_email(
        subject='Plexus Electro CRM - Password Reset Verification Code',
        template_base='password_reset_otp',
        context=context,
        recipient_list=[user.email],
    )
