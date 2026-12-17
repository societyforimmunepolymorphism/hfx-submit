from django.urls import path

from . import admin_views, views, zenodo_views

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", views.login_page, name="login"),
    path("auth/orcid/login/", views.orcid_login, name="orcid-login"),
    path("auth/orcid/callback/", views.orcid_callback, name="orcid-callback"),
    path("auth/zenodo/connect/", zenodo_views.zenodo_authorize, name="zenodo-oauth-start"),
    path("auth/zenodo/callback/", zenodo_views.zenodo_callback, name="zenodo-oauth-callback"),
    path("administration/", admin_views.administration, name="administration"),
    path("onboarding/", views.onboarding, name="onboarding"),
    path("logout/", views.logout_view, name="logout"),
]
