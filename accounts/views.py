from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.contrib.auth.views import LoginView, LogoutView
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


class AdminLogoutView(LogoutView):
    """Log out the authenticated admin user via POST."""


class AdminDashboardView(LoginRequiredMixin, UserPassesTestMixin, TemplateView):
    """Protected landing view shown to authenticated staff/admin users."""

    template_name = 'accounts/dashboard.html'

    def test_func(self):
        return self.request.user.is_staff
