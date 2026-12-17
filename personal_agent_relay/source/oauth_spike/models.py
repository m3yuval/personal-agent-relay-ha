"""Minimal binding for one synthetic, preconfigured OAuth client per agent."""
from django.conf import settings
from django.db import models


class AgentBinding(models.Model):
    # Intent: never repoint an existing Application to another agent. Revoke and
    # provision a new pair; a code/refresh family follows this immutable binding.
    application = models.OneToOneField("oauth2_provider.Application", on_delete=models.CASCADE)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    owner_ref = models.CharField(max_length=96)
    agent_ref = models.CharField(max_length=96)
    consent_label = models.CharField(max_length=80)
    allowed_scopes = models.JSONField()
    revoked = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("owner_ref", "agent_ref"),
                                               name="uniq_agent_binding")]


class ReceiveWakeEntitlement(models.Model):
    """One finite, non-bearer wake authorization, atomically minted with a code exchange."""
    family = models.UUIDField(primary_key=True, editable=False)
    binding = models.ForeignKey(AgentBinding, on_delete=models.CASCADE)
    owner_ref = models.CharField(max_length=96)
    agent_ref = models.CharField(max_length=96)
    resource = models.CharField(max_length=512)
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [models.CheckConstraint(
            condition=models.Q(expires_at__gt=models.F("issued_at")), name="wake_deadline_after_issue")]
