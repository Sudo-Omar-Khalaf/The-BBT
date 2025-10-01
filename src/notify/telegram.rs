use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::models::{Event, Notification, Severity};
use super::{NotificationBackend, NotificationChannel, NotificationStatus};

/// Telegram Bot API configuration
#[derive(Debug, Clone)]
pub struct TelegramConfig {
    /// Bot token from @BotFather
    pub bot_token: String,
    
    /// Chat ID to send messages to
    pub chat_id: i64,
    
    /// API base URL (for testing or custom instances)
    pub api_base_url: String,
    
    /// Request timeout in seconds
    pub timeout_seconds: u64,
    
    /// Maximum retries for failed requests
    pub max_retries: u32,
    
    /// Whether to parse messages as Markdown
    pub parse_mode_markdown: bool,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            bot_token: String::new(),
            chat_id: 0,
            api_base_url: "https://api.telegram.org".to_string(),
            timeout_seconds: 30,
            max_retries: 3,
            parse_mode_markdown: true,
        }
    }
}

/// Telegram API response structures
#[derive(Debug, Deserialize)]
struct TelegramResponse<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
    error_code: Option<i32>,
}

#[derive(Debug, Deserialize)]
struct TelegramMessage {
    message_id: i32,
    date: i64,
    chat: TelegramChat,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramChat {
    id: i64,
    #[serde(rename = "type")]
    chat_type: String,
}

#[derive(Debug, Serialize)]
struct SendMessageRequest {
    chat_id: i64,
    text: String,
    parse_mode: Option<String>,
    disable_web_page_preview: Option<bool>,
    disable_notification: Option<bool>,
}

/// Telegram notification backend
pub struct TelegramBackend {
    config: TelegramConfig,
    client: reqwest::Client,
    last_successful_send: Arc<RwLock<Option<DateTime<Utc>>>>,
    error_count: Arc<AtomicU32>,
}

impl TelegramBackend {
    /// Create a new Telegram backend
    pub fn new(config: TelegramConfig) -> Result<Self> {
        if config.bot_token.is_empty() {
            return Err(anyhow!("Telegram bot token is required"));
        }
        
        if config.chat_id == 0 {
            return Err(anyhow!("Telegram chat ID is required"));
        }
        
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_seconds))
            .user_agent("reconbot/1.0")
            .build()
            .map_err(|e| anyhow!("Failed to create HTTP client: {}", e))?;
        
        Ok(Self {
            config,
            client,
            last_successful_send: Arc::new(RwLock::new(None)),
            error_count: Arc::new(AtomicU32::new(0)),
        })
    }
    
    /// Send a message to Telegram
    async fn send_message(&self, text: &str, disable_notification: bool) -> Result<TelegramMessage> {
        let url = format!(
            "{}/bot{}/sendMessage",
            self.config.api_base_url,
            self.config.bot_token
        );
        
        let request = SendMessageRequest {
            chat_id: self.config.chat_id,
            text: text.to_string(),
            parse_mode: if self.config.parse_mode_markdown {
                Some("Markdown".to_string())
            } else {
                None
            },
            disable_web_page_preview: Some(true),
            disable_notification: Some(disable_notification),
        };
        
        let mut last_error = None;
        
        for attempt in 1..=self.config.max_retries {
            match self.send_message_attempt(&url, &request).await {
                Ok(message) => {
                    // Update success timestamp
                    *self.last_successful_send.write().await = Some(Utc::now());
                    self.error_count.store(0, Ordering::Relaxed);
                    return Ok(message);
                }
                Err(e) => {
                    last_error = Some(e);
                    self.error_count.fetch_add(1, Ordering::Relaxed);
                    
                    if attempt < self.config.max_retries {
                        // Exponential backoff
                        let delay = Duration::from_millis(1000 * (2_u64.pow(attempt - 1)));
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
        
        Err(last_error.unwrap_or_else(|| anyhow!("All retry attempts failed")))
    }
    
    /// Single attempt to send a message
    async fn send_message_attempt(
        &self,
        url: &str,
        request: &SendMessageRequest,
    ) -> Result<TelegramMessage> {
        let response = self
            .client
            .post(url)
            .json(request)
            .send()
            .await
            .map_err(|e| anyhow!("Failed to send HTTP request: {}", e))?;
        
        let status = response.status();
        let response_text = response
            .text()
            .await
            .map_err(|e| anyhow!("Failed to read response body: {}", e))?;
        
        if !status.is_success() {
            return Err(anyhow!(
                "Telegram API returned error status {}: {}",
                status,
                response_text
            ));
        }
        
        let telegram_response: TelegramResponse<TelegramMessage> = serde_json::from_str(&response_text)
            .map_err(|e| anyhow!("Failed to parse Telegram response: {}", e))?;
        
        if !telegram_response.ok {
            return Err(anyhow!(
                "Telegram API error {}: {}",
                telegram_response.error_code.unwrap_or(0),
                telegram_response.description.unwrap_or_else(|| "Unknown error".to_string())
            ));
        }
        
        telegram_response.result.ok_or_else(|| anyhow!("Missing result in successful response"))
    }
    
    /// Format an event for Telegram
    fn format_event_message(&self, event: &Event) -> String {
        let severity_emoji = match event.severity {
            Severity::Critical => "🚨",
            Severity::High => "⚠️",
            Severity::Medium => "📢",
            Severity::Low => "ℹ️",
        };
        
        let event_type_emoji = match event.event_type.to_string().as_str() {
            "NewSubdomain" => "🌐",
            "NewPort" => "🔌",
            "NewService" => "⚙️",
            "CertChange" => "🔒",
            "DnsChange" => "📝",
            "ContentChange" => "📄",
            "VulnFound" => "🔥",
            _ => "🔍",
        };
        
        let target_name = event.target_domain.as_deref().unwrap_or("unknown");
        
        let mut message = format!(
            "{} {} *{:?} Event*\n\n",
            severity_emoji,
            event_type_emoji,
            event.event_type
        );
        
        message.push_str(&format!("**Target:** `{}`\n", target_name));
        message.push_str(&format!("**Severity:** {:?}\n", event.severity));
        message.push_str(&format!("**Score:** {}/100\n", event.score));
        message.push_str(&format!("**Time:** {}\n\n", event.created_at.format("%Y-%m-%d %H:%M UTC")));
        
        message.push_str(&format!("**Description:**\n{}\n\n", event.description));
        
        // Add diff data if available
        if let Some(diff_data) = &event.diff_data {
            if let Ok(diff_str) = serde_json::to_string_pretty(diff_data) {
                let truncated_diff = if diff_str.len() > 500 {
                    format!("{}...\n*[Diff truncated]*", &diff_str[..500])
                } else {
                    diff_str
                };
                message.push_str(&format!("**Changes:**\n```json\n{}\n```\n\n", truncated_diff));
            }
        }
        
        message.push_str(&format!("**Event ID:** `{}`\n", event.id));
        message.push_str("Use `ack-event {}` to acknowledge", event.id.to_string());
        
        // Ensure message isn't too long for Telegram (4096 char limit)
        if message.len() > 4000 {
            message.truncate(3950);
            message.push_str("\n\n*[Message truncated]*");
        }
        
        message
    }
    
    /// Format a digest for Telegram
    fn format_digest_message(&self, content: &str) -> String {
        let mut message = "📊 **Weekly Recon Digest**\n\n".to_string();
        message.push_str(content);
        
        // Ensure message isn't too long for Telegram
        if message.len() > 4000 {
            message.truncate(3950);
            message.push_str("\n\n*[Digest truncated]*");
        }
        
        message
    }
}

#[async_trait]
impl NotificationBackend for TelegramBackend {
    async fn send_notification(&self, event: &Event, _message: &str) -> Result<Notification> {
        let formatted_message = self.format_event_message(event);
        
        // Determine if this should be a silent notification based on severity
        let disable_notification = matches!(event.severity, Severity::Low);
        
        match self.send_message(&formatted_message, disable_notification).await {
            Ok(telegram_message) => {
                Ok(Notification {
                    id: Uuid::new_v4(),
                    event_id: event.id,
                    channel: "telegram".to_string(),
                    destination: self.config.chat_id.to_string(),
                    message_content: formatted_message,
                    sent_at: Some(Utc::now()),
                    delivered_at: Some(Utc::now()), // Assume immediate delivery for successful API call
                    failed_at: None,
                    failure_reason: None,
                    retry_count: 0,
                    created_at: Utc::now(),
                })
            }
            Err(e) => {
                Ok(Notification {
                    id: Uuid::new_v4(),
                    event_id: event.id,
                    channel: "telegram".to_string(),
                    destination: self.config.chat_id.to_string(),
                    message_content: formatted_message,
                    sent_at: None,
                    delivered_at: None,
                    failed_at: Some(Utc::now()),
                    failure_reason: Some(e.to_string()),
                    retry_count: self.config.max_retries,
                    created_at: Utc::now(),
                })
            }
        }
    }
    
    async fn send_digest(&self, content: &str) -> Result<()> {
        let formatted_message = self.format_digest_message(content);
        
        self.send_message(&formatted_message, false).await?;
        Ok(())
    }
    
    async fn test_connection(&self) -> Result<bool> {
        let url = format!(
            "{}/bot{}/getMe",
            self.config.api_base_url,
            self.config.bot_token
        );
        
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| anyhow!("Failed to test Telegram connection: {}", e))?;
        
        let status = response.status();
        if status.is_success() {
            let response_text = response.text().await?;
            let telegram_response: TelegramResponse<serde_json::Value> = 
                serde_json::from_str(&response_text)?;
            Ok(telegram_response.ok)
        } else {
            Ok(false)
        }
    }
    
    fn channel_type(&self) -> NotificationChannel {
        NotificationChannel::Telegram
    }
    
    async fn get_status(&self) -> Result<NotificationStatus> {
        let is_connected = self.test_connection().await.unwrap_or(false);
        
        let status = if is_connected {
            "ok".to_string()
        } else {
            "error".to_string()
        };
        
        let message = if is_connected {
            format!("Connected to chat ID {}", self.config.chat_id)
        } else {
            "Failed to connect to Telegram API".to_string()
        };
        
        Ok(NotificationStatus {
            channel: NotificationChannel::Telegram,
            status,
            message,
            last_successful_send: *self.last_successful_send.read().await,
            error_count: self.error_count.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EventType, Priority};
    
    #[test]
    fn test_telegram_config_validation() {
        let config = TelegramConfig::default();
        assert!(TelegramBackend::new(config).is_err());
        
        let mut config = TelegramConfig::default();
        config.bot_token = "test_token".to_string();
        assert!(TelegramBackend::new(config).is_err());
        
        let mut config = TelegramConfig::default();
        config.bot_token = "test_token".to_string();
        config.chat_id = 123456789;
        assert!(TelegramBackend::new(config).is_ok());
    }
    
    #[test]
    fn test_event_message_formatting() {
        let mut config = TelegramConfig::default();
        config.bot_token = "test_token".to_string();
        config.chat_id = 123456789;
        
        let backend = TelegramBackend::new(config).unwrap();
        
        let event = Event {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            target_domain: Some("example.com".to_string()),
            event_type: EventType::NewSubdomain,
            severity: Severity::High,
            score: 85,
            title: "New subdomain discovered".to_string(),
            description: "Found new subdomain: api.example.com".to_string(),
            old_snapshot_id: None,
            new_snapshot_id: Uuid::new_v4(),
            diff_data: None,
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            suppressed_until: None,
            created_at: Utc::now(),
        };
        
        let message = backend.format_event_message(&event);
        
        assert!(message.contains("⚠️")); // High severity emoji
        assert!(message.contains("🌐")); // NewSubdomain emoji
        assert!(message.contains("example.com"));
        assert!(message.contains("85/100"));
        assert!(message.contains("High"));
    }
    
    #[test]
    fn test_digest_message_formatting() {
        let mut config = TelegramConfig::default();
        config.bot_token = "test_token".to_string();
        config.chat_id = 123456789;
        
        let backend = TelegramBackend::new(config).unwrap();
        
        let digest_content = "This week: 5 new events, 2 critical alerts";
        let message = backend.format_digest_message(digest_content);
        
        assert!(message.contains("📊 **Weekly Recon Digest**"));
        assert!(message.contains(digest_content));
    }
    
    #[test]
    fn test_message_truncation() {
        let mut config = TelegramConfig::default();
        config.bot_token = "test_token".to_string();
        config.chat_id = 123456789;
        
        let backend = TelegramBackend::new(config).unwrap();
        
        // Create a very long message
        let long_content = "A".repeat(5000);
        let message = backend.format_digest_message(&long_content);
        
        assert!(message.len() <= 4000);
        assert!(message.contains("*[Digest truncated]*"));
    }
}
