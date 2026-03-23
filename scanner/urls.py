from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('stay-safe/', views.awareness, name='awareness'),
    path('admin-dashboard/', views.command_center, name='command_center'),
    # path('api/', views.api_docs, name='api_docs'),
]