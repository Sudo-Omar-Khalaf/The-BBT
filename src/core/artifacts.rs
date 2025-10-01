use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use uuid::Uuid;
use sha2::{Sha256, Digest};

/// Artifact types supported by the system
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactType {
    /// Raw tool output (unprocessed)
    RawOutput,
    /// Processed/parsed data
    ProcessedData,
    /// Screenshots or images
    Screenshot,
    /// Configuration files
    Config,
    /// Reports and summaries
    Report,
    /// Custom artifact type
    Custom(String),
}

/// Artifact metadata and storage information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    /// Unique artifact identifier
    pub id: Uuid,
    /// Type of artifact
    pub artifact_type: ArtifactType,
    /// Associated target ID
    pub target_id: Option<Uuid>,
    /// Associated event ID
    pub event_id: Option<Uuid>,
    /// Original filename
    pub filename: String,
    /// MIME type
    pub mime_type: String,
    /// File size in bytes
    pub size_bytes: u64,
    /// SHA256 hash of content
    pub content_hash: String,
    /// Storage path (relative to artifact root)
    pub storage_path: String,
    /// Compression algorithm used (if any)
    pub compression: Option<CompressionType>,
    /// Retention policy
    pub retention_days: u32,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Expiration timestamp (computed)
    pub expires_at: DateTime<Utc>,
    /// Additional metadata
    pub metadata: serde_json::Value,
}

/// Compression types supported
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionType {
    None,
    Gzip,
    Brotli,
    Zstd,
}

/// Artifact manager configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactConfig {
    /// Base directory for artifact storage
    pub storage_root: PathBuf,
    /// Maximum total storage size in bytes
    pub max_storage_bytes: u64,
    /// Default retention period in days
    pub default_retention_days: u32,
    /// Whether to enable compression
    pub enable_compression: bool,
    /// Compression threshold in bytes
    pub compression_threshold_bytes: u64,
    /// Whether to verify checksums on read
    pub verify_checksums: bool,
}

impl Default for ArtifactConfig {
    fn default() -> Self {
        Self {
            storage_root: PathBuf::from("./artifacts"),
            max_storage_bytes: 10 * 1024 * 1024 * 1024, // 10GB
            default_retention_days: 90,
            enable_compression: true,
            compression_threshold_bytes: 1024 * 1024, // 1MB
            verify_checksums: true,
        }
    }
}

/// Artifact statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactStats {
    /// Total number of artifacts
    pub total_artifacts: u64,
    /// Total storage used in bytes
    pub total_storage_bytes: u64,
    /// Artifacts by type
    pub by_type: HashMap<String, u64>,
    /// Artifacts by age (days)
    pub by_age: HashMap<u32, u64>,
    /// Storage usage by type
    pub storage_by_type: HashMap<String, u64>,
    /// Compression ratio
    pub compression_ratio: f64,
}

/// Main artifact manager
pub struct ArtifactManager {
    config: ArtifactConfig,
    artifacts: HashMap<Uuid, Artifact>,
}

impl ArtifactManager {
    /// Create a new artifact manager
    pub fn new(config: ArtifactConfig) -> Result<Self> {
        // Ensure storage directory exists
        std::fs::create_dir_all(&config.storage_root)?;
        
        Ok(Self {
            config,
            artifacts: HashMap::new(),
        })
    }
    
    /// Store a new artifact
    pub async fn store_artifact(
        &mut self,
        artifact_type: ArtifactType,
        filename: &str,
        content: Vec<u8>,
        target_id: Option<Uuid>,
        event_id: Option<Uuid>,
        metadata: serde_json::Value,
    ) -> Result<Artifact> {
        // Generate unique ID
        let id = Uuid::new_v4();
        
        // Calculate content hash
        let mut hasher = Sha256::new();
        hasher.update(&content);
        let content_hash = format!("{:x}", hasher.finalize());
        
        // Determine MIME type
        let mime_type = self.detect_mime_type(filename, &content);
        
        // Determine compression
        let (final_content, compression) = if self.config.enable_compression 
            && content.len() as u64 > self.config.compression_threshold_bytes {
            self.compress_content(content)?
        } else {
            (content, CompressionType::None)
        };
        
        // Generate storage path
        let storage_path = self.generate_storage_path(&id, filename, &compression);
        let full_path = self.config.storage_root.join(&storage_path);
        
        // Ensure directory exists
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        
        // Write file
        std::fs::write(&full_path, &final_content)?;
        
        // Create artifact record
        let artifact = Artifact {
            id,
            artifact_type,
            target_id,
            event_id,
            filename: filename.to_string(),
            mime_type,
            size_bytes: final_content.len() as u64,
            content_hash,
            storage_path,
            compression: if compression == CompressionType::None { None } else { Some(compression) },
            retention_days: self.config.default_retention_days,
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::days(self.config.default_retention_days as i64),
            metadata,
        };
        
        self.artifacts.insert(id, artifact.clone());
        
        Ok(artifact)
    }
    
    /// Retrieve an artifact by ID
    pub async fn get_artifact(&self, id: &Uuid) -> Result<Option<Artifact>> {
        Ok(self.artifacts.get(id).cloned())
    }
    
    /// Read artifact content
    pub async fn read_artifact_content(&self, id: &Uuid) -> Result<Vec<u8>> {
        let artifact = self.artifacts.get(id)
            .ok_or_else(|| anyhow!("Artifact {} not found", id))?;
        
        let full_path = self.config.storage_root.join(&artifact.storage_path);
        let content = std::fs::read(&full_path)?;
        
        // Decompress if necessary
        let final_content = if let Some(compression) = &artifact.compression {
            self.decompress_content(content, compression)?
        } else {
            content
        };
        
        // Verify checksum if enabled
        if self.config.verify_checksums {
            let mut hasher = Sha256::new();
            hasher.update(&final_content);
            let computed_hash = format!("{:x}", hasher.finalize());
            
            if computed_hash != artifact.content_hash {
                return Err(anyhow!("Checksum verification failed for artifact {}", id));
            }
        }
        
        Ok(final_content)
    }
    
    /// List artifacts with optional filters
    pub async fn list_artifacts(
        &self,
        artifact_type: Option<ArtifactType>,
        target_id: Option<Uuid>,
        event_id: Option<Uuid>,
        limit: Option<usize>,
    ) -> Result<Vec<Artifact>> {
        let mut filtered: Vec<_> = self.artifacts.values()
            .filter(|artifact| {
                if let Some(ref filter_type) = artifact_type {
                    if &artifact.artifact_type != filter_type {
                        return false;
                    }
                }
                
                if let Some(filter_target_id) = target_id {
                    if artifact.target_id != Some(filter_target_id) {
                        return false;
                    }
                }
                
                if let Some(filter_event_id) = event_id {
                    if artifact.event_id != Some(filter_event_id) {
                        return false;
                    }
                }
                
                true
            })
            .cloned()
            .collect();
        
        // Sort by creation time (newest first)
        filtered.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        
        if let Some(limit) = limit {
            filtered.truncate(limit);
        }
        
        Ok(filtered)
    }
    
    /// Delete an artifact
    pub async fn delete_artifact(&mut self, id: &Uuid) -> Result<()> {
        let artifact = self.artifacts.remove(id)
            .ok_or_else(|| anyhow!("Artifact {} not found", id))?;
        
        let full_path = self.config.storage_root.join(&artifact.storage_path);
        if full_path.exists() {
            std::fs::remove_file(&full_path)?;
        }
        
        // Clean up empty directories
        if let Some(parent) = full_path.parent() {
            let _ = std::fs::remove_dir(parent); // Ignore error if not empty
        }
        
        Ok(())
    }
    
    /// Clean up expired artifacts
    pub async fn cleanup_expired(&mut self) -> Result<usize> {
        let now = Utc::now();
        let mut cleaned_count = 0;
        
        let expired_ids: Vec<_> = self.artifacts.iter()
            .filter(|(_, artifact)| artifact.expires_at < now)
            .map(|(id, _)| *id)
            .collect();
        
        for id in expired_ids {
            if let Err(e) = self.delete_artifact(&id).await {
                tracing::warn!("Failed to delete expired artifact {}: {}", id, e);
            } else {
                cleaned_count += 1;
            }
        }
        
        Ok(cleaned_count)
    }
    
    /// Get storage statistics
    pub async fn get_stats(&self) -> Result<ArtifactStats> {
        let mut by_type = HashMap::new();
        let mut by_age = HashMap::new();
        let mut storage_by_type = HashMap::new();
        let mut total_storage_bytes = 0;
        let now = Utc::now();
        
        for artifact in self.artifacts.values() {
            // Count by type
            let type_key = format!("{:?}", artifact.artifact_type);
            *by_type.entry(type_key.clone()).or_insert(0) += 1;
            *storage_by_type.entry(type_key).or_insert(0) += artifact.size_bytes;
            
            // Count by age
            let age_days = (now - artifact.created_at).num_days() as u32;
            *by_age.entry(age_days).or_insert(0) += 1;
            
            total_storage_bytes += artifact.size_bytes;
        }
        
        // Calculate compression ratio (simplified)
        let compression_ratio = 1.0; // TODO: Calculate actual compression ratio
        
        Ok(ArtifactStats {
            total_artifacts: self.artifacts.len() as u64,
            total_storage_bytes,
            by_type,
            by_age,
            storage_by_type,
            compression_ratio,
        })
    }
    
    /// Check storage limits and warn if approaching capacity
    pub async fn check_storage_limits(&self) -> Result<StorageStatus> {
        let stats = self.get_stats().await?;
        let usage_ratio = stats.total_storage_bytes as f64 / self.config.max_storage_bytes as f64;
        
        let status = if usage_ratio > 0.95 {
            StorageStatus::Critical
        } else if usage_ratio > 0.85 {
            StorageStatus::Warning
        } else {
            StorageStatus::Ok
        };
        
        Ok(status)
    }
    
    /// Generate storage path for an artifact
    fn generate_storage_path(&self, id: &Uuid, filename: &str, compression: &CompressionType) -> String {
        let id_str = id.to_string();
        let date = Utc::now().format("%Y/%m/%d");
        
        let extension = match compression {
            CompressionType::None => "",
            CompressionType::Gzip => ".gz",
            CompressionType::Brotli => ".br",
            CompressionType::Zstd => ".zst",
        };
        
        format!("{}/{}/{}{}", date, &id_str[..8], filename, extension)
    }
    
    /// Detect MIME type from filename and content
    fn detect_mime_type(&self, filename: &str, _content: &[u8]) -> String {
        // Simple MIME type detection based on extension
        match Path::new(filename).extension().and_then(|s| s.to_str()) {
            Some("json") => "application/json".to_string(),
            Some("xml") => "application/xml".to_string(),
            Some("txt") => "text/plain".to_string(),
            Some("html") => "text/html".to_string(),
            Some("png") => "image/png".to_string(),
            Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
            Some("pdf") => "application/pdf".to_string(),
            _ => "application/octet-stream".to_string(),
        }
    }
    
    /// Compress content
    fn compress_content(&self, content: Vec<u8>) -> Result<(Vec<u8>, CompressionType)> {
        // For now, just return the original content
        // In a real implementation, you would use a compression library
        Ok((content, CompressionType::None))
    }
    
    /// Decompress content
    fn decompress_content(&self, content: Vec<u8>, _compression: &CompressionType) -> Result<Vec<u8>> {
        // For now, just return the original content
        // In a real implementation, you would decompress based on the type
        Ok(content)
    }
}

/// Storage status levels
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageStatus {
    Ok,
    Warning,
    Critical,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    
    fn create_test_config() -> (ArtifactConfig, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let config = ArtifactConfig {
            storage_root: temp_dir.path().to_path_buf(),
            max_storage_bytes: 1024 * 1024, // 1MB
            default_retention_days: 30,
            enable_compression: false,
            compression_threshold_bytes: 1024,
            verify_checksums: true,
        };
        (config, temp_dir)
    }
    
    #[tokio::test]
    async fn test_artifact_creation() {
        let (config, _temp_dir) = create_test_config();
        let mut manager = ArtifactManager::new(config).unwrap();
        
        let content = b"test content".to_vec();
        let artifact = manager.store_artifact(
            ArtifactType::RawOutput,
            "test.txt",
            content,
            None,
            None,
            serde_json::json!({"test": true}),
        ).await.unwrap();
        
        assert_eq!(artifact.filename, "test.txt");
        assert_eq!(artifact.artifact_type, ArtifactType::RawOutput);
        assert_eq!(artifact.size_bytes, 12);
        assert_eq!(artifact.mime_type, "text/plain");
    }
    
    #[tokio::test]
    async fn test_artifact_retrieval() {
        let (config, _temp_dir) = create_test_config();
        let mut manager = ArtifactManager::new(config).unwrap();
        
        let content = b"test content".to_vec();
        let artifact = manager.store_artifact(
            ArtifactType::RawOutput,
            "test.txt",
            content.clone(),
            None,
            None,
            serde_json::json!({}),
        ).await.unwrap();
        
        let retrieved_content = manager.read_artifact_content(&artifact.id).await.unwrap();
        assert_eq!(retrieved_content, content);
    }
    
    #[tokio::test]
    async fn test_artifact_listing() {
        let (config, _temp_dir) = create_test_config();
        let mut manager = ArtifactManager::new(config).unwrap();
        
        // Store multiple artifacts
        for i in 0..3 {
            let content = format!("test content {}", i).into_bytes();
            manager.store_artifact(
                ArtifactType::RawOutput,
                &format!("test{}.txt", i),
                content,
                None,
                None,
                serde_json::json!({}),
            ).await.unwrap();
        }
        
        let artifacts = manager.list_artifacts(None, None, None, None).await.unwrap();
        assert_eq!(artifacts.len(), 3);
        
        // Test filtering by type
        let filtered = manager.list_artifacts(
            Some(ArtifactType::RawOutput),
            None,
            None,
            None,
        ).await.unwrap();
        assert_eq!(filtered.len(), 3);
        
        // Test limit
        let limited = manager.list_artifacts(None, None, None, Some(2)).await.unwrap();
        assert_eq!(limited.len(), 2);
    }
    
    #[tokio::test]
    async fn test_artifact_deletion() {
        let (config, _temp_dir) = create_test_config();
        let mut manager = ArtifactManager::new(config).unwrap();
        
        let content = b"test content".to_vec();
        let artifact = manager.store_artifact(
            ArtifactType::RawOutput,
            "test.txt",
            content,
            None,
            None,
            serde_json::json!({}),
        ).await.unwrap();
        
        // Verify artifact exists
        assert!(manager.get_artifact(&artifact.id).await.unwrap().is_some());
        
        // Delete artifact
        manager.delete_artifact(&artifact.id).await.unwrap();
        
        // Verify artifact is gone
        assert!(manager.get_artifact(&artifact.id).await.unwrap().is_none());
    }
    
    #[tokio::test]
    async fn test_storage_stats() {
        let (config, _temp_dir) = create_test_config();
        let mut manager = ArtifactManager::new(config).unwrap();
        
        // Store test artifacts
        for i in 0..3 {
            let content = format!("test content {}", i).into_bytes();
            manager.store_artifact(
                ArtifactType::RawOutput,
                &format!("test{}.txt", i),
                content,
                None,
                None,
                serde_json::json!({}),
            ).await.unwrap();
        }
        
        let stats = manager.get_stats().await.unwrap();
        assert_eq!(stats.total_artifacts, 3);
        assert!(stats.total_storage_bytes > 0);
        assert!(stats.by_type.contains_key("RawOutput"));
    }
    
    #[tokio::test]
    async fn test_storage_limits() {
        let (config, _temp_dir) = create_test_config();
        let manager = ArtifactManager::new(config).unwrap();
        
        let status = manager.check_storage_limits().await.unwrap();
        assert_eq!(status, StorageStatus::Ok);
    }
}
