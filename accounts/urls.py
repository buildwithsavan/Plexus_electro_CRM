from django.urls import path

from .views import AdminDashboardView, AdminLoginView, AdminLogoutView

urlpatterns = [
    path('', AdminDashboardView.as_view(), name='dashboard'),
    path('login/', AdminLoginView.as_view(), name='login'),
    path('logout/', AdminLogoutView.as_view(), name='logout'),
]
