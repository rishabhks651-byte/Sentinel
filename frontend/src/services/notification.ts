import { apiGet, apiPut } from '../lib/api';
import type { NotificationList, UnreadCount, Notification } from '../types/notification';

export const notificationService = {
  async list(params?: {
    page?: number;
    page_size?: number;
    unread_only?: boolean;
  }): Promise<NotificationList> {
    return apiGet<NotificationList>('/notifications', params);
  },

  async getUnreadCount(): Promise<UnreadCount> {
    return apiGet<UnreadCount>('/notifications/unread-count');
  },

  async markRead(id: string): Promise<Notification> {
    return apiPut<Notification>(`/notifications/${id}/read`);
  },

  async markAllRead(): Promise<{ marked_read: number }> {
    return apiPut<{ marked_read: number }>('/notifications/read-all');
  },
};
