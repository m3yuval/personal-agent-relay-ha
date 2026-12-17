"""Add wake-only metadata; there is intentionally no data backfill."""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("oauth_spike", "0001_initial")]
    operations = [migrations.CreateModel(
        name="ReceiveWakeEntitlement",
        fields=[
            ("family", models.UUIDField(editable=False, primary_key=True, serialize=False)),
            ("owner_ref", models.CharField(max_length=96)),
            ("agent_ref", models.CharField(max_length=96)),
            ("resource", models.CharField(max_length=512)),
            ("issued_at", models.DateTimeField()),
            ("expires_at", models.DateTimeField(db_index=True)),
            ("binding", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                                           to="oauth_spike.agentbinding")),
        ],
        options={"constraints": [models.CheckConstraint(
            condition=models.Q(expires_at__gt=models.F("issued_at")), name="wake_deadline_after_issue")]},
    )]
