from django.urls import path

from .views import (
    AdminDashboardView,
    AdminLoginView,
    AdminLogoutView,
    ForgotPasswordView,
    RegisterView,
)

urlpatterns = [
    path('', AdminDashboardView.as_view(), name='dashboard'),
    path('login/', AdminLoginView.as_view(), name='login'),
    path('logout/', AdminLogoutView.as_view(), name='logout'),
    path('register/', RegisterView.as_view(), name='register'),
    path('forgot-password/', ForgotPasswordView.as_view(), name='forgot_password'),
]
