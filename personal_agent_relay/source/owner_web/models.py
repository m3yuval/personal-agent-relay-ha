"""Django projection of a verified opaque Relay owner, not a login credential."""
from django.conf import settings
from django.db import models


class OwnerPrincipal(models.Model):
    owner_ref = models.CharField(primary_key=True, max_length=43)
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

