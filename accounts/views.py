from datetime import datetime
import time
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout as auth_logout
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.views import LoginView, LogoutView
from django.http import HttpResponseRedirect
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_post_parameters
from django.views.generic import TemplateView

from .forms import AdminLoginForm


@method_decorator(
    [login_not_required, sensitive_post_parameters(), csrf_protect, never_cache],
    name='dispatch',
)
class AdminLoginView(LoginView):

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
