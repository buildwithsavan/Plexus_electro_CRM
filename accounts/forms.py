import re

from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm
from django.core.exceptions import ValidationError

GMAIL_EMAIL_RE = re.compile(r'^[^\s@]+@gmail\.com$', re.IGNORECASE)
MAX_PASSWORD_LENGTH = 15


class AdminLoginForm(AdminAuthenticationForm):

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
