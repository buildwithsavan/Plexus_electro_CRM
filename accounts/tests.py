import re
import time

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core import mail
from django.test import TestCase
from django.urls import reverse

from .models import PasswordResetOTP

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

    def test_login_page_renders_expected_controls_and_links(self):
        response = self.client.get(self.login_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'accounts/login.html')
        self.assertContains(response, 'css/theme.css')
        self.assertContains(response, 'auth-split-card')
        self.assertContains(response, 'auth-card-media')
        self.assertContains(response, 'auth-card-form')
        self.assertContains(response, 'accounts/img/loginpage_image.jpg')
        self.assertNotContains(response, 'auth-split-layout', status_code=200)
        self.assertContains(response, 'Administrator Sign In')
        self.assertContains(response, 'Username or Email')
        self.assertContains(response, 'maxlength="15"')
        self.assertContains(response, 'icon-eye')
        self.assertContains(response, 'icon-eye-off')
        self.assertContains(response, 'style="display: none;"')
        self.assertContains(response, 'csrfmiddlewaretoken')
        self.assertContains(response, reverse('forgot_password'))
        self.assertContains(response, reverse('register'))
        self.assertNotContains(response, 'CRM Admin Portal', status_code=200)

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


class RegistrationTests(TestCase):
    def setUp(self):
        self.register_url = reverse('register')
        self.login_url = reverse('login')

    def test_registration_page_renders_required_fields_and_links(self):
        response = self.client.get(self.register_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'register.html')
        for text in (
            'First Name',
            'Last Name',
            'Username',
            'Email',
            'Password',
            'Confirm Password',
            'Register',
            'Login',
        ):
            self.assertContains(response, text)
        self.assertContains(response, self.login_url)
        self.assertContains(response, 'register-split-card')
        self.assertContains(response, 'register-card-media')
        self.assertContains(response, 'register-card-form')
        self.assertContains(response, 'accounts/img/register_image.jpg')
        self.assertNotContains(response, 'form-row-grid', status_code=200)
        self.assertContains(response, 'data-target="id_password"')
        self.assertContains(response, 'data-target="id_confirm_password"')
        self.assertContains(response, 'maxlength="15"')
        self.assertContains(response, 'style="display: none;"')

    def test_valid_registration_hashes_password_and_redirects_to_login(self):
        response = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'username': 'janedoe',
                'email': 'Jane.Doe@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
            follow=True,
        )
        self.assertRedirects(response, self.login_url)
        self.assertContains(response, 'Registration successful.')

        user = User.objects.get(username='janedoe')
        self.assertEqual(user.first_name, 'Jane')
        self.assertEqual(user.last_name, 'Doe')
        self.assertEqual(user.email, 'jane.doe@gmail.com')
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_staff)
        self.assertNotEqual(user.password, 'StrongUser#99')
        self.assertTrue(user.check_password('StrongUser#99'))

    def test_registration_rejects_mismatched_passwords(self):
        response = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'username': 'janedoe',
                'email': 'jane.doe@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'OtherPass#99',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Password and Confirm Password do not match.')
        self.assertFalse(User.objects.filter(username='janedoe').exists())

    def test_registration_names_allow_digits_and_reject_symbols(self):
        ok_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane2',
                'last_name': 'Doe9',
                'username': 'janedoe2',
                'email': 'jane2@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
            follow=True,
        )
        self.assertRedirects(ok_resp, self.login_url)
        self.assertTrue(User.objects.filter(username='janedoe2', first_name='Jane2', last_name='Doe9').exists())

        bad_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane@',
                'last_name': 'Doe!',
                'username': 'janedoe3',
                'email': 'jane3@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
        )
        self.assertEqual(bad_resp.status_code, 200)
        self.assertContains(bad_resp, 'First Name may contain only letters, digits, and spaces.')
        self.assertContains(bad_resp, 'Last Name may contain only letters, digits, and spaces.')

    def test_registration_username_alphanumeric_and_max_15(self):
        for bad_username in ('jane_doe', 'jane.doe', 'jane-doe', 'jane doe'):
            resp = self.client.post(
                self.register_url,
                {
                    'first_name': 'Jane',
                    'last_name': 'Doe',
                    'username': bad_username,
                    'email': 'jane.alnum@gmail.com',
                    'password': 'StrongUser#99',
                    'confirm_password': 'StrongUser#99',
                },
            )
            self.assertEqual(resp.status_code, 200)
            self.assertContains(
                resp,
                'Username may contain only letters and digits (no symbols or spaces).',
            )

        too_long_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'username': 'A' * 16,
                'email': 'jane.long@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
        )
        self.assertEqual(too_long_resp.status_code, 200)
        self.assertContains(too_long_resp, 'Username must not exceed 15 characters.')

    def test_registration_requires_gmail_and_max_15_password(self):
        non_gmail_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'username': 'janeyahoo',
                'email': 'jane@yahoo.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
        )
        self.assertEqual(non_gmail_resp.status_code, 200)
        self.assertContains(non_gmail_resp, 'Email must be a valid @gmail.com address.')

        long_pw_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Jane',
                'last_name': 'Doe',
                'username': 'janelongpw',
                'email': 'janelongpw@gmail.com',
                'password': 'A1!' + ('x' * 13),
                'confirm_password': 'A1!' + ('x' * 13),
            },
        )
        self.assertEqual(long_pw_resp.status_code, 200)
        self.assertContains(long_pw_resp, 'Password must not exceed 15 characters.')
        self.assertContains(long_pw_resp, 'Confirm Password must not exceed 15 characters.')

    def test_registration_allows_short_and_username_similar_passwords(self):
        response = self.client.post(
            self.register_url,
            {
                'first_name': 'Savan',
                'last_name': 'Patel',
                'username': 'savan',
                'email': 'savan@gmail.com',
                'password': 'savan',
                'confirm_password': 'savan',
            },
            follow=True,
        )
        self.assertRedirects(response, self.login_url)
        user = User.objects.get(username='savan')
        self.assertTrue(user.check_password('savan'))

    def test_registration_enforces_unique_email_and_username(self):
        User.objects.create_user(
            username='existinguser',
            email='taken@gmail.com',
            password='StrongUser#99',
        )

        dup_email_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Alex',
                'last_name': 'Smith',
                'username': 'newuser',
                'email': 'TAKEN@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
        )
        self.assertEqual(dup_email_resp.status_code, 200)
        self.assertContains(
            dup_email_resp, 'An account with this email address already exists.'
        )
        self.assertFalse(User.objects.filter(username='newuser').exists())

        dup_user_resp = self.client.post(
            self.register_url,
            {
                'first_name': 'Alex',
                'last_name': 'Smith',
                'username': 'ExistingUser',
                'email': 'fresh@gmail.com',
                'password': 'StrongUser#99',
                'confirm_password': 'StrongUser#99',
            },
        )
        self.assertEqual(dup_user_resp.status_code, 200)
        self.assertContains(dup_user_resp, 'A user with this username already exists.')


class ForgotPasswordTests(TestCase):
    def setUp(self):
        self.forgot_url = reverse('forgot_password')
        self.verify_url = reverse('verify_otp')
        self.resend_url = reverse('resend_otp')
        self.reset_url = reverse('reset_password')
        self.login_url = reverse('login')
        self.user = User.objects.create_user(
            username='resetuser',
            email='reset.user@gmail.com',
            password='StrongUser#99',
            first_name='Reset',
        )

    def test_forgot_password_page_renders_required_elements(self):
        response = self.client.get(self.forgot_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'forgot_password.html')
        self.assertContains(response, 'auth-split-card')
        self.assertContains(response, 'accounts/img/forgot_password_image.jpg')
        self.assertContains(response, 'Forgot Password?')
        self.assertContains(response, 'Enter your registered email address.')
        self.assertContains(response, 'type="email"')
        self.assertContains(response, 'Send OTP')
        self.assertContains(response, 'Back to Login')
        self.assertContains(response, self.login_url)
        self.assertNotContains(response, '<svg', status_code=200)

    def test_send_otp_stores_session_and_emails_registered_user(self):
        response = self.client.post(
            self.forgot_url,
            {'email': 'Reset.User@Gmail.com'},
            follow=True,
        )
        self.assertRedirects(response, self.verify_url)
        self.assertTemplateUsed(response, 'verify_otp.html')
        self.assertContains(response, 'auth-split-card')
        self.assertContains(response, 'accounts/img/verify_otp_image.jpg')
        self.assertContains(response, 'Verify Your Email')
        self.assertContains(response, 'Verify OTP')
        self.assertContains(response, 'Resend OTP')
        self.assertNotContains(
            response,
            'A 6-digit OTP has been sent to your registered email address.',
            status_code=200,
        )

        otp_record = PasswordResetOTP.objects.get(user=self.user)
        self.assertFalse(otp_record.is_used)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ['reset.user@gmail.com'])

        match = re.search(r'\b(\d{6})\b', mail.outbox[0].body)
        self.assertIsNotNone(match)
        raw_otp = match.group(1)
        self.assertNotEqual(otp_record.code_hash, raw_otp)
        self.assertTrue(otp_record.verify_code(raw_otp))

        session = self.client.session
        self.assertEqual(session.get('reset_otp'), raw_otp)
        self.assertEqual(session.get('reset_email'), 'reset.user@gmail.com')
        self.assertGreater(session.get('otp_expiry', 0), time.time())
        self.assertEqual(session.get('otp_attempts'), 0)
        self.assertFalse(session.get('otp_verified'))

        self.assertEqual(len(mail.outbox[0].alternatives), 1)
        html_content, mime_type = mail.outbox[0].alternatives[0]
        self.assertEqual(mime_type, 'text/html')
        self.assertIn(raw_otp, html_content)
        self.assertIn('Plexus Electro CRM', html_content)
        self.assertIn('#6e56cf', html_content)
        self.assertIn('#f5f5ff', html_content)
        self.assertNotIn('<svg', html_content)

    def test_send_otp_unknown_email_rejected_without_sending_otp(self):
        response = self.client.post(
            self.forgot_url,
            {'email': 'nonexistent@gmail.com'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(
            response, 'No active account is registered with this email address.'
        )
        self.assertEqual(PasswordResetOTP.objects.count(), 0)
        self.assertEqual(len(mail.outbox), 0)
        self.assertNotIn('reset_otp', self.client.session)

    def test_verify_otp_requires_active_session(self):
        response = self.client.get(self.verify_url, follow=True)
        self.assertRedirects(response, self.forgot_url)

    def test_verify_otp_expired_clears_session_and_redirects(self):
        self.client.post(self.forgot_url, {'email': 'reset.user@gmail.com'})
        session = self.client.session
        otp = session['reset_otp']
        session['otp_expiry'] = time.time() - 10
        session.save()

        response = self.client.post(self.verify_url, {'otp': otp}, follow=True)
        self.assertRedirects(response, self.forgot_url)
        self.assertContains(response, 'Your OTP has expired.')
        self.assertNotIn('reset_otp', self.client.session)
        self.assertNotIn('reset_email', self.client.session)

    def test_verify_otp_limits_attempts_and_clears_session(self):
        self.client.post(self.forgot_url, {'email': 'reset.user@gmail.com'})
        wrong_otp = '000000' if self.client.session['reset_otp'] != '000000' else '111111'

        for attempt in range(4):
            resp = self.client.post(self.verify_url, {'otp': wrong_otp})
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, f'{4 - attempt} attempt(s) remaining.')
            self.assertIn('reset_otp', self.client.session)

        final_resp = self.client.post(self.verify_url, {'otp': wrong_otp}, follow=True)
        self.assertRedirects(final_resp, self.forgot_url)
        self.assertContains(final_resp, 'Too many invalid OTP attempts.')
        self.assertNotIn('reset_otp', self.client.session)
        self.assertNotIn('reset_email', self.client.session)

    def test_resend_otp_enforces_cooldown_then_issues_new_otp(self):
        self.client.post(self.forgot_url, {'email': 'reset.user@gmail.com'})
        first_otp = self.client.session['reset_otp']

        early_resp = self.client.post(self.resend_url, follow=True)
        self.assertRedirects(early_resp, self.verify_url)
        self.assertContains(early_resp, 'before requesting a new OTP.')
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(self.client.session['reset_otp'], first_otp)

        session = self.client.session
        session['otp_resend_available_at'] = time.time() - 5
        session.save()

        ok_resp = self.client.post(self.resend_url, follow=True)
        self.assertRedirects(ok_resp, self.verify_url)
        self.assertContains(ok_resp, 'A new 6-digit OTP has been sent')
        self.assertEqual(len(mail.outbox), 2)
        self.assertGreater(self.client.session['otp_expiry'], time.time())

    def test_reset_password_requires_verified_otp_session(self):
        direct_resp = self.client.get(self.reset_url, follow=True)
        self.assertRedirects(direct_resp, self.forgot_url)

        self.client.post(self.forgot_url, {'email': 'reset.user@gmail.com'})
        unverified_resp = self.client.get(self.reset_url, follow=True)
        self.assertRedirects(unverified_resp, self.forgot_url)

    def test_full_otp_verification_and_password_reset_flow(self):
        self.client.post(self.forgot_url, {'email': 'reset.user@gmail.com'})
        otp = self.client.session['reset_otp']

        verify_resp = self.client.post(self.verify_url, {'otp': otp}, follow=True)
        self.assertRedirects(verify_resp, self.reset_url)
        self.assertTemplateUsed(verify_resp, 'reset_password.html')
        self.assertContains(verify_resp, 'auth-split-card')
        self.assertContains(verify_resp, 'accounts/img/reset_password_image.jpg')
        self.assertContains(verify_resp, 'New Password')
        self.assertContains(verify_resp, 'Confirm New Password')
        self.assertContains(verify_resp, 'Reset Password')
        self.assertContains(verify_resp, 'data-target="id_new_password"')
        self.assertContains(verify_resp, 'data-target="id_confirm_new_password"')

        session_after_verify = self.client.session
        self.assertNotIn('reset_otp', session_after_verify)
        self.assertTrue(session_after_verify.get('otp_verified'))

        mismatch_resp = self.client.post(
            self.reset_url,
            {'new_password': 'NewPass#123', 'confirm_new_password': 'OtherPass#1'},
        )
        self.assertEqual(mismatch_resp.status_code, 200)
        self.assertContains(
            mismatch_resp, 'New Password and Confirm New Password do not match.'
        )

        reset_resp = self.client.post(
            self.reset_url,
            {'new_password': 'NewPass#123', 'confirm_new_password': 'NewPass#123'},
            follow=True,
        )
        self.assertRedirects(reset_resp, self.login_url)
        self.assertContains(reset_resp, 'Your password has been reset successfully.')

        self.user.refresh_from_db()
        self.assertNotEqual(self.user.password, 'NewPass#123')
        self.assertTrue(self.user.check_password('NewPass#123'))
        self.assertFalse(self.user.check_password('StrongUser#99'))
        self.assertNotIn('otp_verified', self.client.session)
        self.assertNotIn('reset_email', self.client.session)
