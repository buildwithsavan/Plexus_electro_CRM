from datetime import datetime
import secrets
import time
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth import logout as auth_logout
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.views import LoginView, LogoutView, RedirectURLMixin
from django.core.mail import send_mail
from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_post_parameters
from django.views.generic import FormView, TemplateView
from .forms import AdminLoginForm, ForgotPasswordForm, RegistrationForm
from .models import PasswordResetOTP

User = get_user_model()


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
    """Forgot password view that issues and emails a time-limited OTP."""

    template_name = 'forgot_password.html'
    form_class = ForgotPasswordForm
    success_url = reverse_lazy('forgot_password')

    def form_valid(self, form):
        email = form.cleaned_data['email']
        matching_users = User.objects.filter(email__iexact=email, is_active=True)

        for user in matching_users:
            otp_code = f'{secrets.randbelow(1_000_000):06d}'
            PasswordResetOTP.create_for_user(user, otp_code, ttl_minutes=10)
            send_mail(
                subject='Plexus Electro CRM - Password Reset OTP',
                message=(
                    f'Hello {user.first_name or user.username},\n\n'
                    f'Your one-time passcode (OTP) to reset your password is: {otp_code}\n'
                    'This code expires in 10 minutes.\n\n'
                    'If you did not request this, you can safely ignore this email.'
                ),
                from_email=getattr(
                    settings, 'DEFAULT_FROM_EMAIL', 'noreply@plexuselectro.local'
                ),
                recipient_list=[user.email],
                fail_silently=False,
            )

        messages.success(
            self.request,
            'If an account with that email exists, an OTP has been sent to your email address.',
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
