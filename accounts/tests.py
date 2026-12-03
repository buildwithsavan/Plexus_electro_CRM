import time
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.test import TestCase
from django.urls import reverse

User = get_user_model()


class AdminLoginTests(TestCase):
    def setUp(self):
        self.staff_user = User.objects.create_user(
            username='crm_admin',
            email='crm.admin@gmail.com',
            password='AdminPass123!',
            is_staff=True,
        )
        self.regular_user = User.objects.create_user(
            username='regular_user',
            email='regular.user@gmail.com',
            password='AdminPass123!',
            is_staff=False,
        )
        self.inactive_staff = User.objects.create_user(
            username='inactive_admin',
            email='inactive.admin@gmail.com',
            password='AdminPass123!',
            is_staff=True,
            is_active=False,
        )
        self.login_url = reverse('login')
        self.logout_url = reverse('logout')
        self.dashboard_url = reverse('dashboard')

    def test_login_page_renders_without_registration_links(self):
        response = self.client.get(self.login_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'accounts/login.html')
        self.assertContains(response, 'css/theme.css')
        self.assertContains(response, 'auth-layout')
        self.assertContains(response, 'auth-card')
        self.assertNotContains(response, 'auth-split-layout', status_code=200)
        self.assertContains(response, 'Administrator Sign In')
        self.assertContains(response, 'Username or Email')
        self.assertContains(response, 'maxlength="15"')
        self.assertContains(response, 'icon-eye')
        self.assertContains(response, 'icon-eye-off')
        self.assertContains(response, 'style="display: none;"')
        self.assertContains(response, 'csrfmiddlewaretoken')
        self.assertNotContains(response, 'CRM Admin Portal', status_code=200)
        self.assertNotContains(response, 'Register', status_code=200)
        self.assertNotContains(response, 'Sign Up', status_code=200)

    def test_no_registration_routes_exist(self):
        for path in ('/register/', '/signup/', '/accounts/register/', '/accounts/signup/'):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 404)

    def test_unauthenticated_dashboard_redirects_to_login(self):
        response = self.client.get(self.dashboard_url)
        self.assertRedirects(response, f'{self.login_url}?next={self.dashboard_url}')

    def test_staff_user_can_login_with_username(self):
        response = self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'AdminPass123!'},
        )
        self.assertRedirects(response, self.dashboard_url)

        dashboard_response = self.client.get(self.dashboard_url)
        self.assertEqual(dashboard_response.status_code, 200)
        self.assertContains(dashboard_response, 'crm_admin')

    def test_staff_user_can_login_with_gmail_address(self):
        response = self.client.post(
            self.login_url,
            {'username': 'CRM.Admin@Gmail.com', 'password': 'AdminPass123!'},
        )
        self.assertRedirects(response, self.dashboard_url)

    def test_non_gmail_email_rejected(self):
        for bad_email in ('crm.admin@yahoo.com', 'crm.admin@outlook.com', '@gmail.com', 'crm.admin@'):
            response = self.client.post(
                self.login_url,
                {'username': bad_email, 'password': 'AdminPass123!'},
            )
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.wsgi_request.user.is_authenticated)
            self.assertContains(response, 'Email login requires a valid @gmail.com address.')

    def test_password_max_15_characters_enforced(self):
        exact_15_user = User.objects.create_user(
            username='admin15',
            email='admin15@gmail.com',
            password='A' * 15,
            is_staff=True,
        )
        long_16_user = User.objects.create_user(
            username='admin16',
            email='admin16@gmail.com',
            password='B' * 16,
            is_staff=True,
        )

        ok_response = self.client.post(
            self.login_url,
            {'username': exact_15_user.email, 'password': 'A' * 15},
        )
        self.assertRedirects(ok_response, self.dashboard_url)
        self.client.logout()

        
        fail_response = self.client.post(
            self.login_url,
            {'username': long_16_user.email, 'password': 'B' * 16},
        )
        self.assertEqual(fail_response.status_code, 200)
        self.assertFalse(fail_response.wsgi_request.user.is_authenticated)
        self.assertContains(fail_response, 'Password must not exceed 15 characters.')

    def test_login_respects_safe_next_url_and_ignores_external_next(self):
        response = self.client.post(
            f'{self.login_url}?next=/admin/',
            {'username': 'crm_admin', 'password': 'AdminPass123!', 'next': '/admin/'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, '/admin/')

        self.client.logout()
        unsafe_response = self.client.post(
            self.login_url,
            {
                'username': 'crm_admin',
                'password': 'AdminPass123!',
                'next': 'https://evil.example.com/',
            },
        )
        self.assertRedirects(unsafe_response, self.dashboard_url)

    def test_invalid_credentials_rejected(self):
        response = self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'WrongPassword'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request.user.is_authenticated)
        self.assertContains(response, 'Please enter a correct username or @gmail.com email')

    def test_non_staff_user_cannot_login_or_access_dashboard(self):
        response = self.client.post(
            self.login_url,
            {'username': 'regular.user@gmail.com', 'password': 'AdminPass123!'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request.user.is_authenticated)
        self.assertContains(response, 'staff account')

        self.client.force_login(self.regular_user)
        dashboard_response = self.client.get(self.dashboard_url)
        self.assertEqual(dashboard_response.status_code, 403)

        login_response = self.client.get(self.login_url)
        self.assertEqual(login_response.status_code, 200)

    def test_inactive_staff_user_cannot_login(self):
        response = self.client.post(
            self.login_url,
            {'username': 'inactive.admin@gmail.com', 'password': 'AdminPass123!'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request.user.is_authenticated)

    def test_authenticated_staff_user_redirects_away_from_login(self):
        self.client.force_login(self.staff_user)
        response = self.client.get(self.login_url)
        self.assertRedirects(response, self.dashboard_url)

    def test_logout_requires_post_and_redirects_to_login(self):
        self.client.force_login(self.staff_user)
        get_response = self.client.get(self.logout_url)
        self.assertEqual(get_response.status_code, 405)

        post_response = self.client.post(self.logout_url)
        self.assertRedirects(post_response, self.login_url)
        self.assertFalse(post_response.wsgi_request.user.is_authenticated)

    def test_login_sets_session_metadata_and_dashboard_prevents_caching(self):
        self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'AdminPass123!'},
        )
        session = self.client.session
        self.assertIn('login_at', session)
        self.assertIn('last_activity', session)

        dashboard_response = self.client.get(self.dashboard_url)
        self.assertEqual(dashboard_response.status_code, 200)
        self.assertContains(dashboard_response, 'css/theme.css')
        self.assertContains(dashboard_response, 'bootstrap.min.css')
        self.assertContains(dashboard_response, 'accounts/css/dashboard.css')
        self.assertContains(dashboard_response, 'offcanvas-lg')
        self.assertContains(dashboard_response, 'navbar')
        self.assertContains(dashboard_response, 'adminSidebar')
        self.assertContains(dashboard_response, 'sidebar-scroll')
        for label in (
            'Dashboard',
            'Analytics',
            'Customer',
            'Quotations',
            'Product',
            'Inventory',
            'Django Admin',
            'Log Out',
        ):
            self.assertContains(dashboard_response, label)
        self.assertNotContains(dashboard_response, '<svg', status_code=200)
        self.assertNotContains(dashboard_response, 'Soon', status_code=200)
        self.assertNotContains(dashboard_response, 'Welcome,', status_code=200)
        self.assertNotContains(dashboard_response, 'Open Django Admin', status_code=200)
        self.assertNotContains(dashboard_response, 'session-pill', status_code=200)
        self.assertContains(dashboard_response, 'Total Customers')
        self.assertContains(dashboard_response, 'Idle Timeout')
        cache_control = dashboard_response.get('Cache-Control', '')
        self.assertIn('no-store', cache_control)
        self.assertIn('no-cache', cache_control)

    def test_logout_flushes_session_from_database_and_shows_message(self):
        self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'AdminPass123!'},
        )
        old_session_key = self.client.session.session_key
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        logout_response = self.client.post(self.logout_url, follow=True)
        self.assertRedirects(logout_response, self.login_url)
        self.assertFalse(Session.objects.filter(session_key=old_session_key).exists())
        self.assertContains(logout_response, 'You have been signed out successfully.')
        self.assertFalse(logout_response.wsgi_request.user.is_authenticated)

        after_logout = self.client.get(self.dashboard_url)
        self.assertRedirects(after_logout, f'{self.login_url}?next={self.dashboard_url}')

    def test_idle_session_timeout_logs_out_user_and_flushes_session(self):
        self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'AdminPass123!'},
        )
        session = self.client.session
        old_session_key = session.session_key
        session['last_activity'] = time.time() - 3600
        session.save()

        response = self.client.get(self.dashboard_url, follow=True)
        self.assertRedirects(response, f'{self.login_url}?next={self.dashboard_url}')
        self.assertFalse(Session.objects.filter(session_key=old_session_key).exists())
        self.assertFalse(response.wsgi_request.user.is_authenticated)
        self.assertContains(
            response,
            'Your session expired due to inactivity. Please sign in again.',
        )

    def test_active_session_refreshes_last_activity(self):
        self.client.post(
            self.login_url,
            {'username': 'crm_admin', 'password': 'AdminPass123!'},
        )
        session = self.client.session
        stale_activity = time.time() - 60
        session['last_activity'] = stale_activity
        session.save()

        response = self.client.get(self.dashboard_url)
        self.assertEqual(response.status_code, 200)
        self.assertGreater(self.client.session['last_activity'], stale_activity)
