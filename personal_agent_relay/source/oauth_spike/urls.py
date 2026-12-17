from django.urls import path
from oauth2_provider.views import OAuthProtectedResourceMetadataView, OAuthServerMetadataView

from .views import OwnerConsent, RelayRevokeView, RelayTokenView

provider = [
    path(".well-known/oauth-authorization-server", OAuthServerMetadataView.as_view(),
         name="oauth-server-metadata"),
    path(".well-known/oauth-protected-resource/mcp", OAuthProtectedResourceMetadataView.as_view(),
         name="oauth-resource-metadata"),
    path("authorize/", OwnerConsent.as_view(), name="authorize"),
    path("token/", RelayTokenView.as_view(), name="token"),
    path("revoke_token/", RelayRevokeView.as_view(), name="revoke-token"),
]
