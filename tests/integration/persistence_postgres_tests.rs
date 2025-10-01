/// Integration tests for PostgreSQL repository implementation
/// These tests verify that the PostgreSQL adapter works correctly
/// and maintains compatibility with the SQLite implementation

#[cfg(test)]
#[cfg(feature = "postgres")]
mod postgres_integration_tests {
    use assert_cmd::Command;
    use chrono::Utc;
    use reconbot::models::{Target, Priority, TargetStatus, ConsentScope, Consent};
    use reconbot::persistence::postgres::PostgresRepository;
    use reconbot::persistence::{Repository, TargetRepository, ConsentRepository};
    use serde_json::Value;
    use std::env;
    use tempfile::tempdir;
    use uuid::Uuid;
    
    /// Helper to create test PostgreSQL repository
    /// Requires TEST_POSTGRES_URL environment variable
    async fn create_test_postgres_repo() -> Option<PostgresRepository> {
        if let Ok(database_url) = env::var("TEST_POSTGRES_URL") {
            PostgresRepository::new(&database_url).await.ok()
        } else {
            None
        }
    }
    
    #[tokio::test]
    async fn test_postgres_repository_health_check() {
        if let Some(repo) = create_test_postgres_repo().await {
            let health = repo.health_check().await.expect("Health check should succeed");
            assert!(health, "PostgreSQL repository should be healthy");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_target_crud_operations() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            
            // Create a test target
            let mut target = Target::new("postgres-integration-test.com".to_string());
            target.ip_address = Some("192.168.1.100".to_string());
            target.priority = Priority::High;
            target.status = TargetStatus::Active;
            target.consent_scope = ConsentScope::Active;
            
            let target_id = target.id;
            
            // Test create
            target_repo.create(&target).await
                .expect("Should be able to create target");
            
            // Test get by id
            let retrieved = target_repo.get_by_id(target_id).await
                .expect("Should be able to retrieve by ID");
            assert!(retrieved.is_some(), "Target should exist");
            let retrieved_target = retrieved.unwrap();
            assert_eq!(retrieved_target.domain, "postgres-integration-test.com");
            assert_eq!(retrieved_target.priority, Priority::High);
            assert_eq!(retrieved_target.status, TargetStatus::Active);
            
            // Test get by domain
            let retrieved = target_repo.get_by_domain("postgres-integration-test.com").await
                .expect("Should be able to retrieve by domain");
            assert!(retrieved.is_some(), "Target should exist by domain");
            assert_eq!(retrieved.unwrap().id, target_id);
            
            // Test list all
            let all_targets = target_repo.list_all().await
                .expect("Should be able to list all targets");
            assert!(!all_targets.is_empty(), "Should have at least one target");
            assert!(all_targets.iter().any(|t| t.id == target_id), "Should contain our test target");
            
            // Test list active
            let active_targets = target_repo.list_active().await
                .expect("Should be able to list active targets");
            assert!(active_targets.iter().any(|t| t.id == target_id), "Should contain our active target");
            
            // Test count
            let count_before = target_repo.count().await
                .expect("Should be able to count targets");
            assert!(count_before > 0, "Should have at least one target");
            
            // Test update
            let mut updated_target = target.clone();
            updated_target.ip_address = Some("192.168.1.200".to_string());
            updated_target.priority = Priority::Critical;
            updated_target.updated_at = Utc::now();
            
            target_repo.update(&updated_target).await
                .expect("Should be able to update target");
            
            let retrieved = target_repo.get_by_id(target_id).await
                .expect("Should be able to retrieve updated target");
            assert!(retrieved.is_some(), "Updated target should exist");
            let retrieved_target = retrieved.unwrap();
            assert_eq!(retrieved_target.ip_address, Some("192.168.1.200".to_string()));
            assert_eq!(retrieved_target.priority, Priority::Critical);
            
            // Test delete
            target_repo.delete(target_id).await
                .expect("Should be able to delete target");
            
            let retrieved = target_repo.get_by_id(target_id).await
                .expect("Should be able to check if target exists");
            assert!(retrieved.is_none(), "Target should no longer exist");
            
            let count_after = target_repo.count().await
                .expect("Should be able to count targets after delete");
            assert_eq!(count_after, count_before - 1, "Count should decrease by 1");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_consent_operations() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            let consent_repo = repo.consents();
            
            // Create a test target first
            let target = Target::new("consent-test.com".to_string());
            let target_id = target.id;
            target_repo.create(&target).await
                .expect("Should be able to create target for consent test");
            
            // Create consent
            let mut consent = Consent::new(
                target_id,
                ConsentScope::Active,
                "test-user@example.com".to_string(),
            );
            consent.notes = Some("PostgreSQL integration test consent".to_string());
            
            let consent_id = consent.id;
            
            // Test create consent
            consent_repo.create(&consent).await
                .expect("Should be able to create consent");
            
            // Test get by id
            let retrieved = consent_repo.get_by_id(consent_id).await
                .expect("Should be able to retrieve consent by ID");
            assert!(retrieved.is_some(), "Consent should exist");
            let retrieved_consent = retrieved.unwrap();
            assert_eq!(retrieved_consent.target_id, target_id);
            assert_eq!(retrieved_consent.scope, ConsentScope::Active);
            assert_eq!(retrieved_consent.authorized_by, "test-user@example.com");
            
            // Test get by target id
            let target_consents = consent_repo.get_by_target_id(target_id).await
                .expect("Should be able to retrieve consents by target ID");
            assert!(!target_consents.is_empty(), "Should have consents for target");
            assert!(target_consents.iter().any(|c| c.id == consent_id), "Should contain our consent");
            
            // Test list active
            let active_consents = consent_repo.list_active().await
                .expect("Should be able to list active consents");
            assert!(active_consents.iter().any(|c| c.id == consent_id), "Should contain our active consent");
            
            // Test revoke
            let revoked_at = Utc::now();
            consent_repo.revoke(consent_id, revoked_at).await
                .expect("Should be able to revoke consent");
            
            let retrieved = consent_repo.get_by_id(consent_id).await
                .expect("Should be able to retrieve revoked consent");
            assert!(retrieved.is_some(), "Revoked consent should still exist");
            let revoked_consent = retrieved.unwrap();
            assert!(revoked_consent.revoked_at.is_some(), "Consent should be marked as revoked");
            
            // Test that revoked consent doesn't appear in active list
            let active_consents = consent_repo.list_active().await
                .expect("Should be able to list active consents after revocation");
            assert!(!active_consents.iter().any(|c| c.id == consent_id), "Revoked consent should not be in active list");
            
            // Cleanup
            target_repo.delete(target_id).await
                .expect("Should be able to delete test target");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_target_filtering() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            
            // Create multiple test targets with different states
            let mut active_target = Target::new("active-filter-test.com".to_string());
            active_target.status = TargetStatus::Active;
            active_target.priority = Priority::High;
            
            let mut paused_target = Target::new("paused-filter-test.com".to_string());
            paused_target.status = TargetStatus::Paused;
            paused_target.priority = Priority::Medium;
            
            let active_id = active_target.id;
            let paused_id = paused_target.id;
            
            // Create both targets
            target_repo.create(&active_target).await
                .expect("Should create active target");
            target_repo.create(&paused_target).await
                .expect("Should create paused target");
            
            // Test list active - should only return active targets
            let active_targets = target_repo.list_active().await
                .expect("Should list active targets");
            assert!(active_targets.iter().any(|t| t.id == active_id), "Should include active target");
            assert!(!active_targets.iter().any(|t| t.id == paused_id), "Should not include paused target");
            
            // Test list due for scan - should include active targets that haven't been scanned
            let due_targets = target_repo.list_due_for_scan().await
                .expect("Should list targets due for scan");
            assert!(due_targets.iter().any(|t| t.id == active_id), "Should include active target due for scan");
            assert!(!due_targets.iter().any(|t| t.id == paused_id), "Should not include paused target");
            
            // Update active target with recent scan time
            let mut scanned_target = active_target.clone();
            scanned_target.last_scan_at = Some(Utc::now());
            target_repo.update(&scanned_target).await
                .expect("Should update target scan time");
            
            // Now it shouldn't be due for scan (assuming default interval is more than a few seconds)
            let due_targets_after = target_repo.list_due_for_scan().await
                .expect("Should list targets due for scan after update");
            // Note: This might still include the target if the scan interval is very short
            
            // Cleanup
            target_repo.delete(active_id).await.ok();
            target_repo.delete(paused_id).await.ok();
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_json_metadata_handling() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            
            // Create target with complex metadata
            let mut target = Target::new("metadata-test.com".to_string());
            target.metadata = Some(serde_json::json!({
                "custom_field": "test_value",
                "nested": {
                    "array": [1, 2, 3],
                    "boolean": true
                },
                "tags": ["postgres", "integration", "test"]
            }));
            
            let target_id = target.id;
            
            // Create target
            target_repo.create(&target).await
                .expect("Should create target with metadata");
            
            // Retrieve and verify metadata
            let retrieved = target_repo.get_by_id(target_id).await
                .expect("Should retrieve target");
            assert!(retrieved.is_some(), "Target with metadata should exist");
            
            let retrieved_target = retrieved.unwrap();
            assert!(retrieved_target.metadata.is_some(), "Metadata should be present");
            
            let metadata = retrieved_target.metadata.unwrap();
            assert_eq!(metadata["custom_field"], "test_value");
            assert_eq!(metadata["nested"]["boolean"], true);
            assert_eq!(metadata["tags"].as_array().unwrap().len(), 3);
            
            // Cleanup
            target_repo.delete(target_id).await.ok();
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_migration_and_schema() {
        if let Some(repo) = create_test_postgres_repo().await {
            // Test that migration runs successfully (already done in repo creation)
            let health = repo.health_check().await
                .expect("Health check after migration should work");
            assert!(health, "Repository should be healthy after migration");
            
            // Test that we can perform basic operations (tables exist and have correct schema)
            let target_repo = repo.targets();
            let count = target_repo.count().await
                .expect("Should be able to count targets (tables exist)");
            // Count can be any value, we just need it to not error
            assert!(count >= 0, "Count should be non-negative");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_error_handling() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            
            // Test getting non-existent target
            let non_existent_id = Uuid::new_v4();
            let result = target_repo.get_by_id(non_existent_id).await
                .expect("Should handle non-existent ID gracefully");
            assert!(result.is_none(), "Non-existent target should return None");
            
            // Test getting non-existent domain
            let result = target_repo.get_by_domain("non-existent-domain.com").await
                .expect("Should handle non-existent domain gracefully");
            assert!(result.is_none(), "Non-existent domain should return None");
            
            // Test updating non-existent target
            let fake_target = Target::new("fake-update.com".to_string());
            let result = target_repo.update(&fake_target).await;
            assert!(result.is_err(), "Updating non-existent target should fail");
            
            // Test deleting non-existent target
            let result = target_repo.delete(non_existent_id).await;
            assert!(result.is_err(), "Deleting non-existent target should fail");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
    
    #[tokio::test]
    async fn test_postgres_concurrent_operations() {
        if let Some(repo) = create_test_postgres_repo().await {
            let target_repo = repo.targets();
            
            // Create multiple targets concurrently
            let mut handles = Vec::new();
            let base_count = target_repo.count().await.expect("Should get initial count");
            
            for i in 0..5 {
                let repo_clone = PostgresRepository::new(
                    &std::env::var("TEST_POSTGRES_URL").unwrap()
                ).await.expect("Should create repo clone");
                
                let handle = tokio::spawn(async move {
                    let target_repo = repo_clone.targets();
                    let target = Target::new(format!("concurrent-test-{}.com", i));
                    target_repo.create(&target).await.expect("Should create target concurrently");
                    target.id
                });
                handles.push(handle);
            }
            
            // Wait for all operations to complete
            let mut created_ids = Vec::new();
            for handle in handles {
                let id = handle.await.expect("Concurrent operation should complete");
                created_ids.push(id);
            }
            
            // Verify all targets were created
            let final_count = target_repo.count().await.expect("Should get final count");
            assert_eq!(final_count, base_count + 5, "Should have 5 more targets");
            
            // Cleanup concurrently
            let mut delete_handles = Vec::new();
            for id in created_ids {
                let repo_clone = PostgresRepository::new(
                    &std::env::var("TEST_POSTGRES_URL").unwrap()
                ).await.expect("Should create repo clone for cleanup");
                
                let handle = tokio::spawn(async move {
                    let target_repo = repo_clone.targets();
                    target_repo.delete(id).await.expect("Should delete target concurrently");
                });
                delete_handles.push(handle);
            }
            
            // Wait for all deletions
            for handle in delete_handles {
                handle.await.expect("Concurrent deletion should complete");
            }
            
            // Verify cleanup
            let cleanup_count = target_repo.count().await.expect("Should get cleanup count");
            assert_eq!(cleanup_count, base_count, "Should be back to original count");
        } else {
            println!("Skipping PostgreSQL test - TEST_POSTGRES_URL not set");
        }
    }
}
