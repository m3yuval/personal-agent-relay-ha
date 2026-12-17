"""Owner staging routes only. Not connected to the OAuth adapter."""
from django.urls import path

from .page import owner_asset, owner_page
from .views import bootstrap, owner_logout, passkey

urlpatterns = [
    path("owner/", owner_page, name="owner-ui"),
    path("owner/assets/<str:asset>", owner_asset, name="owner-ui-asset"),
    path("owner/bootstrap/", bootstrap),
    path("owner/logout/", owner_logout),
    path("owner/register/start/", passkey, {"purpose": "register", "operation": "start"}),
    path("owner/register/finish/", passkey, {"purpose": "register", "operation": "finish"}),
    path("owner/login/start/", passkey, {"purpose": "authenticate", "operation": "start"}),
    path("owner/login/finish/", passkey, {"purpose": "authenticate", "operation": "finish"}),
]

