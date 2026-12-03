import time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout as auth_logout
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.cache import add_never_cache_headers


class SessionIdleTimeoutMiddleware:
    """Enforce sliding server-side idle expiration for authenticated sessions."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            logout_path = reverse('logout')
            if request.path != logout_path:
                now = time.time()
                timeout = getattr(settings, 'SESSION_IDLE_TIMEOUT', settings.SESSION_COOKIE_AGE)
                last_activity = request.session.get('last_activity')

                if last_activity is not None and (now - float(last_activity)) > timeout:
                    auth_logout(request)
                    messages.warning(
                        request,
                        'Your session expired due to inactivity. Please sign in again.',
                    )
                    login_url = reverse('login')
                    if request.method == 'GET' and request.path != login_url:
                        query = urlencode({'next': request.get_full_path()})
                        response = redirect(f'{login_url}?{query}')
                    else:
                        response = redirect(login_url)
                    add_never_cache_headers(response)
                    return response

                request.session['last_activity'] = now

        return self.get_response(request)
