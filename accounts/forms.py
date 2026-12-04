import re
from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError

GMAIL_EMAIL_RE = re.compile(r'^[^\s@]+@gmail\.com$', re.IGNORECASE)
NAME_ALNUM_SPACE_RE = re.compile(r'^[A-Za-z0-9 ]+$')
USERNAME_ALNUM_RE = re.compile(r'^[A-Za-z0-9]+$')
MAX_USERNAME_LENGTH = 15
MAX_PASSWORD_LENGTH = 15
User = get_user_model()


class AdminLoginForm(AdminAuthenticationForm):
    """Admin login form supporting username or @gmail.com email and <=15-char password."""

    error_messages = {
        **AdminAuthenticationForm.error_messages,
        'invalid_login': (
            'Please enter a correct username or @gmail.com email and password '
            'for a staff account. Note that both fields may be case-sensitive.'
        ),
    }

    username = forms.CharField(
        label='Username or Email',
        max_length=254,
        widget=forms.TextInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter username or email',
                'autocomplete': 'username',
                'autofocus': True,
            }
        ),
    )
    password = forms.CharField(
        label='Password',
        strip=False,
        max_length=MAX_PASSWORD_LENGTH,
        error_messages={
            'max_length': f'Password must not exceed {MAX_PASSWORD_LENGTH} characters.',
        },
        widget=forms.PasswordInput(
            attrs={
                'class': 'form-input password-input',
                'placeholder': 'Enter password',
                'autocomplete': 'current-password',
                'maxlength': str(MAX_PASSWORD_LENGTH),
            }
        ),
    )

    def __init__(self, request=None, *args, **kwargs):
        super().__init__(request=request, *args, **kwargs)
        # Allow email addresses up to 254 chars even when User.username max_length is 150.
        self.fields['username'].max_length = 254
        self.fields['username'].widget.attrs['maxlength'] = 254

    def clean_username(self):
        identifier = (self.cleaned_data.get('username') or '').strip()
        if '@' in identifier and not GMAIL_EMAIL_RE.match(identifier):
            raise ValidationError(
                'Email login requires a valid @gmail.com address.',
                code='invalid_gmail_domain',
            )
        return identifier


class RegistrationForm(forms.ModelForm):
    """User registration form backed by Django's built-in User model and password hashing."""

    first_name = forms.CharField(
        label='First Name',
        max_length=50,
        required=True,
        widget=forms.TextInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter first name',
                'autocomplete': 'given-name',
                'autofocus': True,
            }
        ),
    )
    last_name = forms.CharField(
        label='Last Name',
        max_length=50,
        required=True,
        widget=forms.TextInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter last name',
                'autocomplete': 'family-name',
            }
        ),
    )
    username = forms.CharField(
        label='Username',
        max_length=MAX_USERNAME_LENGTH,
        required=True,
        error_messages={
            'max_length': f'Username must not exceed {MAX_USERNAME_LENGTH} characters.',
        },
        widget=forms.TextInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter username',
                'autocomplete': 'username',
                'maxlength': str(MAX_USERNAME_LENGTH),
            }
        ),
    )
    email = forms.EmailField(
        label='Email',
        max_length=254,
        required=True,
        widget=forms.EmailInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter email address',
                'autocomplete': 'email',
            }
        ),
    )
    password = forms.CharField(
        label='Password',
        strip=False,
        max_length=MAX_PASSWORD_LENGTH,
        error_messages={
            'max_length': f'Password must not exceed {MAX_PASSWORD_LENGTH} characters.',
        },
        widget=forms.PasswordInput(
            attrs={
                'class': 'form-input password-input',
                'placeholder': 'Enter password',
                'autocomplete': 'new-password',
                'maxlength': str(MAX_PASSWORD_LENGTH),
            }
        ),
    )
    confirm_password = forms.CharField(
        label='Confirm Password',
        strip=False,
        max_length=MAX_PASSWORD_LENGTH,
        error_messages={
            'max_length': (
                f'Confirm Password must not exceed {MAX_PASSWORD_LENGTH} characters.'
            ),
        },
        widget=forms.PasswordInput(
            attrs={
                'class': 'form-input password-input',
                'placeholder': 'Confirm password',
                'autocomplete': 'new-password',
                'maxlength': str(MAX_PASSWORD_LENGTH),
            }
        ),
    )

    class Meta:
        model = User
        fields = ('first_name', 'last_name', 'username', 'email')

    def _clean_name_field(self, field_name, label):
        value = (self.cleaned_data.get(field_name) or '').strip()
        if not value:
            raise ValidationError(f'{label} is required.')
        if not NAME_ALNUM_SPACE_RE.match(value):
            raise ValidationError(
                f'{label} may contain only letters, digits, and spaces.'
            )
        return value

    def clean_first_name(self):
        return self._clean_name_field('first_name', 'First Name')

    def clean_last_name(self):
        return self._clean_name_field('last_name', 'Last Name')

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if len(username) > MAX_USERNAME_LENGTH:
            raise ValidationError(
                f'Username must not exceed {MAX_USERNAME_LENGTH} characters.'
            )
        if not USERNAME_ALNUM_RE.match(username):
            raise ValidationError(
                'Username may contain only letters and digits (no symbols or spaces).'
            )
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError('A user with this username already exists.')
        return username

    def clean_email(self):
        email = (self.cleaned_data.get('email') or '').strip().lower()
        if not GMAIL_EMAIL_RE.match(email):
            raise ValidationError('Email must be a valid @gmail.com address.')
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError('An account with this email address already exists.')
        return email

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get('password')
        confirm_password = cleaned_data.get('confirm_password')

        if password and confirm_password and password != confirm_password:
            self.add_error('confirm_password', 'Password and Confirm Password do not match.')

        return cleaned_data

    def save(self, commit=True):
        user = super().save(commit=False)
        user.first_name = self.cleaned_data['first_name']
        user.last_name = self.cleaned_data['last_name']
        user.username = self.cleaned_data['username']
        user.email = self.cleaned_data['email']
        user.set_password(self.cleaned_data['password'])
        user.is_active = True
        user.is_staff = False
        if commit:
            user.save()
        return user


class ForgotPasswordForm(forms.Form):
    """Form to request a password reset OTP for a registered email address."""

    email = forms.EmailField(
        label='Email',
        max_length=254,
        required=True,
        widget=forms.EmailInput(
            attrs={
                'class': 'form-input',
                'placeholder': 'Enter your registered email address',
                'autocomplete': 'email',
                'autofocus': True,
            }
        ),
    )

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()


class OTPVerifyForm(forms.Form):
    """Form to verify the 6-digit OTP sent to the user's email."""

    otp = forms.CharField(
        label='OTP',
        max_length=6,
        min_length=6,
        required=True,
        error_messages={
            'min_length': 'Please enter the 6-digit OTP.',
            'max_length': 'OTP must be 6 digits.',
        },
        widget=forms.TextInput(
            attrs={
                'class': 'form-input otp-input',
                'placeholder': 'Enter 6-digit OTP',
                'inputmode': 'numeric',
                'autocomplete': 'one-time-code',
                'maxlength': '6',
                'autofocus': True,
            }
        ),
    )

    def clean_otp(self):
        code = (self.cleaned_data.get('otp') or '').strip()
        if not code.isdigit() or len(code) != 6:
            raise ValidationError('Please enter a valid 6-digit numeric OTP.')
        return code


class ResetPasswordForm(forms.Form):
    """Form to set a new password after OTP verification."""

    new_password = forms.CharField(
        label='New Password',
        strip=False,
        max_length=MAX_PASSWORD_LENGTH,
        error_messages={
            'max_length': f'Password must not exceed {MAX_PASSWORD_LENGTH} characters.',
        },
        widget=forms.PasswordInput(
            attrs={
                'class': 'form-input password-input',
                'placeholder': 'Enter new password',
                'autocomplete': 'new-password',
                'maxlength': str(MAX_PASSWORD_LENGTH),
                'autofocus': True,
            }
        ),
    )
    confirm_new_password = forms.CharField(
        label='Confirm New Password',
        strip=False,
        max_length=MAX_PASSWORD_LENGTH,
        error_messages={
            'max_length': (
                f'Confirm New Password must not exceed {MAX_PASSWORD_LENGTH} characters.'
            ),
        },
        widget=forms.PasswordInput(
            attrs={
                'class': 'form-input password-input',
                'placeholder': 'Confirm new password',
                'autocomplete': 'new-password',
                'maxlength': str(MAX_PASSWORD_LENGTH),
            }
        ),
    )

    def __init__(self, user=None, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean(self):
        cleaned_data = super().clean()
        new_password = cleaned_data.get('new_password')
        confirm_new_password = cleaned_data.get('confirm_new_password')

        if (
            new_password
            and confirm_new_password
            and new_password != confirm_new_password
        ):
            self.add_error(
                'confirm_new_password',
                'New Password and Confirm New Password do not match.',
            )

        return cleaned_data
