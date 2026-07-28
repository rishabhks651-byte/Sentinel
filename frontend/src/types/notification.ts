export interface Notification {
  id: string
  user_id: string
  type: string
  title: string
  message: string | null
  is_read: boolean
  related_resource_id: string | null
  related_resource_type: string | null
  created_at: string
}

export interface NotificationList {
  items: Notification[]
  total: number
  page: number
  page_size: number
  unread_count: number
}

export interface UnreadCount {
  count: number
}
