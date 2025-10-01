use anyhow::Result;
use async_trait::async_trait;

pub mod telegram;

use crate::models::{Event, Notification};

/// Notification channel types
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NotificationChannel {
    Telegram,
    Webhook,
    Email,
}

/// Trait for notification backends
#[async_trait]
pub trait NotificationBackend: Send + Sync {
    /// Send a notification for an event
    async fn send_notification(&self, event: &Event, message: &str) -> Result<Notification>;
    
    /// Send a digest message
    async fn send_digest(&self, content: &str) -> Result<()>;
    
    /// Test the notification channel connectivity
    async fn test_connection(&self) -> Result<bool>;
    
    /// Get the channel type
    fn channel_type(&self) -> NotificationChannel;
    
    /// Get status information for health checks
    async fn get_status(&self) -> Result<NotificationStatus>;
}

/// Status information for notification channels
#[derive(Debug, Clone)]
pub struct NotificationStatus {
    pub channel: NotificationChannel,
    pub status: String,
    pub message: String,
    pub last_successful_send: Option<chrono::DateTime<chrono::Utc>>,
    pub error_count: u32,
}

/// Notification dispatcher that manages multiple backends
pub struct NotificationDispatcher {
    backends: Vec<Box<dyn NotificationBackend>>,
}

impl NotificationDispatcher {
    /// Create a new notification dispatcher
    pub fn new() -> Self {
        Self {
            backends: Vec::new(),
        }
    }
    
    /// Add a notification backend
    pub fn add_backend(&mut self, backend: Box<dyn NotificationBackend>) {
        self.backends.push(backend);
    }
    
    /// Send notifications for an event to all backends
    pub async fn send_event_notification(&self, event: &Event, message: &str) -> Result<Vec<Notification>> {
        let mut notifications = Vec::new();
        
        for backend in &self.backends {
            match backend.send_notification(event, message).await {
                Ok(notification) => notifications.push(notification),
                Err(e) => {
                    tracing::error!(
                        "Failed to send notification via {:?}: {}",
                        backend.channel_type(),
                        e
                    );
                }
            }
        }
        
        Ok(notifications)
    }
    
    /// Send digest to all backends
    pub async fn send_digest(&self, content: &str) -> Result<()> {
        for backend in &self.backends {
            if let Err(e) = backend.send_digest(content).await {
                tracing::error!(
                    "Failed to send digest via {:?}: {}",
                    backend.channel_type(),
                    e
                );
            }
        }
        
        Ok(())
    }
    
    /// Test all notification backends
    pub async fn test_all_connections(&self) -> Result<Vec<NotificationStatus>> {
        let mut statuses = Vec::new();
        
        for backend in &self.backends {
            let status = backend.get_status().await.unwrap_or_else(|e| NotificationStatus {
                channel: backend.channel_type(),
                status: "error".to_string(),
                message: format!("Failed to get status: {}", e),
                last_successful_send: None,
                error_count: 1,
            });
            statuses.push(status);
        }
        
        Ok(statuses)
    }
}

impl Default for NotificationDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// Factory function to create a notification dispatcher with Telegram backend
pub fn create_telegram_dispatcher(bot_token: String, chat_id: i64) -> Result<NotificationDispatcher> {
    let config = telegram::TelegramConfig {
        bot_token,
        chat_id,
        ..Default::default()
    };
    
    let telegram_backend = telegram::TelegramBackend::new(config)?;
    let mut dispatcher = NotificationDispatcher::new();
    dispatcher.add_backend(Box::new(telegram_backend));
    
    Ok(dispatcher)
}

/// Create a notification dispatcher from environment variables
pub fn create_dispatcher_from_env() -> Result<Option<NotificationDispatcher>> {
    if let (Ok(bot_token), Ok(chat_id_str)) = (
        std::env::var("TELEGRAM_BOT_TOKEN"),
        std::env::var("TELEGRAM_CHAT_ID")
    ) {
        let chat_id: i64 = chat_id_str.parse()
            .map_err(|_| anyhow::anyhow!("Invalid TELEGRAM_CHAT_ID format"))?;
        
        let dispatcher = create_telegram_dispatcher(bot_token, chat_id)?;
        Ok(Some(dispatcher))
    } else {
        Ok(None)
    }
}
