from django.contrib import admin
from .models import ScanHistory, ScamAwarenessVideo

# Admin panel me tables dikhane ke liye
admin.site.register(ScanHistory)
admin.site.register(ScamAwarenessVideo)