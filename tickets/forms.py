from django import forms
from .models import Comment, Ticket

class TicketForm(forms.ModelForm):
    class Meta:
        model = Ticket
        # Browser input must never determine owner or initial status.
        fields = ["title", "description"]

class CommentForm(forms.ModelForm):
    class Meta:
        model = Comment
        fields = ["text"]
        widgets = {"text": forms.Textarea(attrs={"rows": 3})}

class StatusForm(forms.ModelForm):
    class Meta:
        model = Ticket
        fields = ["status"]
