from django.contrib import admin
from .models import CustomUser, Task, Notification, AuditLog


class CustomUserAdmin(admin.ModelAdmin):
    list_display = ('username', 'email', 'role', 'is_active', 'date_joined')
    search_fields = ['username', 'email']
    list_filter = ['role']
  # Prevent manual edits


class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'action', 'user', 'ip_address')
    list_filter = ('action',)
    search_fields = ('user__username', 'ip_address')
    readonly_fields = ('user', 'action', 'ip_address', 'user_agent', 'timestamp', 'metadata')

    def has_add_permission(self, request):
        return False


admin.site.register(CustomUser, CustomUserAdmin)
admin.site.register(Task)
admin.site.register(Notification)
admin.site.register(AuditLog, AuditLogAdmin)