from django.db import models

class ScanHistory(models.Model):
    url = models.URLField(max_length=500)
    risk_score = models.IntegerField()
    status = models.CharField(max_length=50)
    color = models.CharField(max_length=20)
    scanned_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.url

# NAYA CODE: YouTube Videos ke liye Model
class ScamAwarenessVideo(models.Model):
    title = models.CharField(max_length=200, help_text="Video ka title (e.g., New OTP Scam)")
    description = models.TextField(help_text="Video ke baare mein 2 line ki detail", blank=True, null=True)
    embed_code = models.TextField(help_text="YouTube se copy kiya hua pura <iframe...> code yahan paste karein")
    is_active = models.BooleanField(default=True, help_text="Tick hatane se video website se gayab ho jayegi")
    added_on = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.title