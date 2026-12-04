from datetime import datetime
import math
import secrets
import time
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth import logout as auth_logout
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.views import LoginView, LogoutView, RedirectURLMixin
from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_post_parameters
from django.views.generic import FormView, TemplateView
from .emails import send_password_reset_otp_email
from .forms import (
    AdminLoginForm,
    ForgotPasswordForm,
    OTPVerifyForm,
    RegistrationForm,
    ResetPasswordForm,
)
from .models import PasswordResetOTP

User = get_user_model()

OTP_EXPIRY_SECONDS = 300
OTP_RESEND_COOLDOWN_SECONDS = 60
MAX_OTP_ATTEMPTS = 5
RESET_VERIFIED_TTL_SECONDS = 600

RESET_SESSION_KEYS = (
    'reset_otp',
    'reset_email',
    'otp_expiry',
    'otp_attempts',
    'otp_resend_available_at',
    'otp_verified',
    'reset_verified_at',
)


def _clear_reset_session(session):
    """Remove all password-reset and OTP keys from the current session."""
    for key in RESET_SESSION_KEYS:
        session.pop(key, None)


def _get_active_user_by_email(email):
    """Return the first active user matching email (case-insensitive), or None."""
    if not email:
        return None
    return User.objects.filter(email__iexact=email, is_active=True).first()


def _issue_reset_otp(request, user):
    """Generate a 6-digit OTP, store it in session with expiry, and email the user."""
    otp_code = str(100000 + secrets.randbelow(900000))
    now = time.time()

    request.session['reset_otp'] = otp_code
    request.session['reset_email'] = user.email.lower()
    request.session['otp_expiry'] = now + OTP_EXPIRY_SECONDS
    request.session['otp_attempts'] = 0
    request.session['otp_resend_available_at'] = now + OTP_RESEND_COOLDOWN_SECONDS
    request.session['otp_verified'] = False

    PasswordResetOTP.create_for_user(
        user, otp_code, ttl_minutes=max(1, OTP_EXPIRY_SECONDS // 60)
    )
    send_password_reset_otp_email(
        user, otp_code, ttl_minutes=max(1, OTP_EXPIRY_SECONDS // 60)
    )


@method_decorator(
    [login_not_required, sensitive_post_parameters(), csrf_protect, never_cache],
    name='dispatch',
)
class AdminLoginView(LoginView):
    """Custom admin login page backed by Django's authentication system."""

    template_name = 'accounts/login.html'
    authentication_form = AdminLoginForm
    redirect_authenticated_user = True

    def dispatch(self, request, *args, **kwargs):
    
        if request.user.is_authenticated and not request.user.is_staff:
            return super(LoginView, self).dispatch(request, *args, **kwargs)
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        response = super().form_valid(form)
        self.request.session['login_at'] = timezone.now().isoformat()
        self.request.session['last_activity'] = time.time()
        return response


@method_decorator(
    [
        login_not_required,
        sensitive_post_parameters('password', 'confirm_password'),
        csrf_protect,
        never_cache,
    ],
    name='dispatch',
)
class RegisterView(RedirectURLMixin, FormView):
    """User registration view backed by Django's built-in User model."""

    template_name = 'register.html'
    form_class = RegistrationForm
    next_page = reverse_lazy('login')

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and request.user.is_staff:
            return redirect('dashboard')
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        form.save()
        messages.success(
            self.request,
            'Registration successful. Please sign in with your credentials.',
        )
        return HttpResponseRedirect(self.get_success_url())


@method_decorator([login_not_required, csrf_protect, never_cache], name='dispatch')
class ForgotPasswordView(FormView):
    """Forgot password view that checks account existence, stores OTP in session, and emails it."""

    template_name = 'forgot_password.html'
    form_class = ForgotPasswordForm
    success_url = reverse_lazy('verify_otp')

    def form_valid(self, form):
        email = form.cleaned_data['email']
        user = _get_active_user_by_email(email)

        if user is None:
            _clear_reset_session(self.request.session)
            form.add_error(
                'email',
                'No active account is registered with this email address.',
            )
            return self.form_invalid(form)

        _issue_reset_otp(self.request, user)
        return super().form_valid(form)


@method_decorator([login_not_required, csrf_protect, never_cache], name='dispatch')
class VerifyOTPView(FormView):
    """Verify the session-stored OTP before allowing password reset."""

    template_name = 'verify_otp.html'
    form_class = OTPVerifyForm
    success_url = reverse_lazy('reset_password')

    def _validate_session_or_redirect(self, request):
        stored_otp = request.session.get('reset_otp')
        reset_email = request.session.get('reset_email')
        otp_expiry = request.session.get('otp_expiry')

        if not stored_otp or not reset_email or otp_expiry is None:
            _clear_reset_session(request.session)
            messages.warning(
                request,
                'Please enter your registered email address to request an OTP.',
            )
            return None, redirect('forgot_password')

        if time.time() > float(otp_expiry):
            _clear_reset_session(request.session)
            messages.error(
                request,
                'Your OTP has expired. Please request a new OTP.',
            )
            return None, redirect('forgot_password')

        user = _get_active_user_by_email(reset_email)
        if user is None:
            _clear_reset_session(request.session)
            messages.error(
                request,
                'Unable to match this OTP to an active account. Please try again.',
            )
            return None, redirect('forgot_password')

        return user, None

    def dispatch(self, request, *args, **kwargs):
        user, redirect_response = self._validate_session_or_redirect(request)
        if redirect_response is not None:
            return redirect_response
        self.reset_user = user
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        resend_at = float(self.request.session.get('otp_resend_available_at', 0))
        attempts = int(self.request.session.get('otp_attempts', 0))
        context.update(
            {
                'reset_email': self.request.session.get('reset_email', ''),
                'resend_wait_seconds': max(0, math.ceil(resend_at - time.time())),
                'attempts_remaining': max(0, MAX_OTP_ATTEMPTS - attempts),
            }
        )
        return context

    def form_valid(self, form):
        stored_otp = str(self.request.session.get('reset_otp', ''))
        entered_otp = form.cleaned_data['otp']

        if not secrets.compare_digest(entered_otp, stored_otp):
            attempts = int(self.request.session.get('otp_attempts', 0)) + 1
            self.request.session['otp_attempts'] = attempts
            if attempts >= MAX_OTP_ATTEMPTS:
                _clear_reset_session(self.request.session)
                messages.error(
                    self.request,
                    'Too many invalid OTP attempts. Please request a new OTP.',
                )
                return redirect('forgot_password')

            remaining = MAX_OTP_ATTEMPTS - attempts
            form.add_error('otp', f'Invalid OTP. {remaining} attempt(s) remaining.')
            return self.form_invalid(form)

        PasswordResetOTP.objects.filter(
            user=self.reset_user, is_used=False
        ).update(is_used=True)
        for key in ('reset_otp', 'otp_expiry', 'otp_attempts', 'otp_resend_available_at'):
            self.request.session.pop(key, None)
        self.request.session['otp_verified'] = True
        self.request.session['reset_verified_at'] = time.time()

        messages.success(
            self.request,
            'OTP verified successfully. Please enter your new password.',
        )
        return super().form_valid(form)


@method_decorator([login_not_required, csrf_protect, never_cache], name='dispatch')
class ResendOTPView(View):
    """Issue a new OTP via POST when the resend cooldown has elapsed."""

    http_method_names = ['post', 'options']

    def post(self, request, *args, **kwargs):
        reset_email = request.session.get('reset_email')
        user = _get_active_user_by_email(reset_email)
        if not reset_email or user is None:
            _clear_reset_session(request.session)
            messages.warning(
                request,
                'Please enter your registered email address to request an OTP.',
            )
            return redirect('forgot_password')

        resend_at = float(request.session.get('otp_resend_available_at', 0))
        now = time.time()
        if now < resend_at:
            remaining = math.ceil(resend_at - now)
            messages.warning(
                request,
                f'Please wait {remaining} second(s) before requesting a new OTP.',
            )
            return redirect('verify_otp')

        _issue_reset_otp(request, user)
        messages.success(
            request,
            'A new 6-digit OTP has been sent to your registered email address.',
        )
        return redirect('verify_otp')


@method_decorator(
    [
        login_not_required,
        sensitive_post_parameters('new_password', 'confirm_new_password'),
        csrf_protect,
        never_cache,
    ],
    name='dispatch',
)
class ResetPasswordView(FormView):
    """Set a new hashed password for the verified reset session."""

    template_name = 'reset_password.html'
    form_class = ResetPasswordForm
    success_url = reverse_lazy('login')

    def _get_verified_user_or_redirect(self, request):
        otp_verified = request.session.get('otp_verified') is True
        reset_email = request.session.get('reset_email')
        verified_at = request.session.get('reset_verified_at')

        if (
            not otp_verified
            or not reset_email
            or verified_at is None
            or (time.time() - float(verified_at)) > RESET_VERIFIED_TTL_SECONDS
        ):
            _clear_reset_session(request.session)
            messages.warning(
                request,
                'Please verify your OTP before resetting your password.',
            )
            return None, redirect('forgot_password')

        user = _get_active_user_by_email(reset_email)
        if user is None:
            _clear_reset_session(request.session)
            messages.error(
                request,
                'Account could not be found. Please request a new OTP.',
            )
            return None, redirect('forgot_password')

        return user, None

    def dispatch(self, request, *args, **kwargs):
        user, redirect_response = self._get_verified_user_or_redirect(request)
        if redirect_response is not None:
            return redirect_response
        self.verified_user = user
        return super().dispatch(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.verified_user
        return kwargs

    def form_valid(self, form):
        new_password = form.cleaned_data['new_password']
        self.verified_user.set_password(new_password)
        self.verified_user.save(update_fields=['password'])
        _clear_reset_session(self.request.session)
        messages.success(
            self.request,
            'Your password has been reset successfully. Please sign in.',
        )
        return super().form_valid(form)


@method_decorator([csrf_protect, never_cache], name='dispatch')
class AdminLogoutView(LogoutView):
    """Log out the authenticated admin user via POST and flush the session."""

    def post(self, request, *args, **kwargs):
        was_authenticated = request.user.is_authenticated
        auth_logout(request)
        if was_authenticated:
            messages.success(request, 'You have been signed out successfully.')
        redirect_to = self.get_success_url()
        if redirect_to != request.get_full_path():
            return HttpResponseRedirect(redirect_to)
        return super().get(request, *args, **kwargs)


@method_decorator(never_cache, name='dispatch')
class AdminDashboardView(LoginRequiredMixin, UserPassesTestMixin, TemplateView):
    """Protected landing view shown to authenticated staff/admin users."""

    template_name = 'accounts/dashboard.html'

    def test_func(self):
        return self.request.user.is_staff

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        login_at_raw = self.request.session.get('login_at')
        login_at = None
        if login_at_raw:
            try:
                login_at = datetime.fromisoformat(login_at_raw)
            except ValueError:
                login_at = None

        timeout_seconds = getattr(
            settings, 'SESSION_IDLE_TIMEOUT', settings.SESSION_COOKIE_AGE
        )
        context.update(
            {
                'login_at': login_at,
                'session_timeout_minutes': max(1, timeout_seconds // 60),
            }
        )
        return context
