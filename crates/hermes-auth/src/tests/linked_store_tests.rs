// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::store_key_tests::{b64, key, key_file, opens, sealed_store, write_key_file, FakeVault};
use super::*;
use crate::store_key::{self, Notice};
use std::os::unix::fs::symlink;

#[cfg(unix)]
#[test]
fn resolving_a_store_stops_at_the_root_and_propagates_invalid_parents() {
    let root = std::path::Path::new("/");
    assert_eq!(store_key::resolved_store_path(root), root);

    let dir = tempdir().unwrap();
    let file = dir.path().join("profile");
    std::fs::write(&file, b"unchanged").unwrap();
    let path = file.join("nested/tokens.json");
    let error = store_key::write_target(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory);
    assert_eq!(std::fs::read(&file).unwrap(), b"unchanged");
}

#[tokio::test]
async fn a_legacy_file_moves_only_after_enabling_the_vault() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    write_key_file(&link, &key(1));
    let vault = Arc::new(FakeVault {
        off_by_default: true,
        ..Default::default()
    });

    let loaded = store_key::load(&link, Some(vault.clone())).await.unwrap();
    assert!(opens(&real, &loaded));
    assert_eq!(key_file(&link), Some(b64(&key(1))));
    assert_eq!(key_file(&real), None);
    assert!(vault.entries.lock().unwrap().is_empty());

    let enabled = Arc::new(FakeVault::default());
    let loaded = store_key::load(&link, Some(enabled.clone())).await.unwrap();
    assert!(opens(&real, &loaded));
    assert_eq!(
        enabled.value(&store_key::entry_name(&real)),
        Some(b64(&key(1)))
    );
    assert_eq!(key_file(&link), None);
}

#[tokio::test]
async fn a_stale_legacy_file_does_not_hide_the_key_when_disabling_the_vault() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    write_key_file(&link, &key(2));
    let vault = Arc::new(FakeVault {
        off_by_default: true,
        ..Default::default()
    });
    let entry = store_key::entry_name(&real);
    vault.put(&entry, &b64(&key(1)));

    let loaded = store_key::load(&link, Some(vault.clone())).await.unwrap();
    assert!(opens(&real, &loaded));
    assert_eq!(key_file(&real), Some(b64(&key(1))));
    assert_eq!(key_file(&link), Some(b64(&key(2))));
    assert_eq!(vault.value(&entry), None);
}

#[test]
fn malformed_target_keys_are_never_replaced_by_legacy_keys() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    write_key_file(&link, &key(1));
    let entry = store_key::entry_name(&real);
    let vault = FakeVault::holding(&entry, "invalid");

    let resolved = store_key::resolve(&link, Some(&vault), true).unwrap();
    assert!(opens(&real, &resolved.key));
    assert_eq!(vault.value(&entry).as_deref(), Some("invalid"));
    std::fs::write(real.with_extension("key"), "invalid").unwrap();
    let result = store_key::resolve(&link, None, false);
    assert!(matches!(result, Err(AgentError::Config(_))));
    assert_eq!(key_file(&real).as_deref(), Some("invalid"));
    assert_eq!(key_file(&link), Some(b64(&key(1))));
}

#[test]
fn an_unconfirmed_migration_keeps_the_original_file() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    write_key_file(&link, &key(1));
    let vault = FakeVault {
        forgets: true,
        ..Default::default()
    };

    let failed = store_key::resolve(&link, Some(&vault), true).unwrap();
    assert!(matches!(failed.notices.as_slice(), [Notice::Fallback(_)]));
    assert!(opens(&real, &failed.key));
    assert_eq!(key_file(&link), Some(b64(&key(1))));
    let moved = store_key::resolve(&link, None, false).unwrap();
    assert_eq!(moved.notices, [Notice::MovedToKeyFile]);
    assert_eq!(key_file(&real), Some(b64(&key(1))));
    assert_eq!(key_file(&link), None);
    assert!(opens(&real, &moved.key));
}

#[test]
fn a_confirmed_file_copy_reports_a_legacy_entry_that_cannot_be_deleted() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    let vault = FakeVault {
        delete_fails: Some("locked"),
        ..Default::default()
    };
    let entry = store_key::legacy_entry_name(&link);
    vault.put(&entry, &b64(&key(1)));

    let moved = store_key::resolve(&link, Some(&vault), false).unwrap();
    assert_eq!(
        moved.notices,
        [Notice::MovedToKeyFile, Notice::EntryKept("locked".into())]
    );
    assert_eq!(vault.value(&entry), Some(b64(&key(1))));
    assert_eq!(key_file(&real), Some(b64(&key(1))));
    assert!(opens(&real, &moved.key));
}

#[test]
fn migration_removes_only_the_legacy_key_that_opens_the_store() {
    for file_opens in [false, true] {
        let dir = tempdir().unwrap();
        let real = sealed_store(dir.path(), &key(1));
        let link = dir.path().join("link.json");
        let entry = store_key::entry_name(&link);
        symlink(&real, &link).unwrap();
        let (file, stored) = if file_opens { (1, 2) } else { (2, 1) };
        write_key_file(&link, &key(file));
        let vault = FakeVault::holding(&entry, &b64(&key(stored)));

        let moved = store_key::resolve(&link, Some(&vault), true).unwrap();
        assert!(opens(&real, &moved.key));
        assert_eq!(key_file(&link), (!file_opens).then(|| b64(&key(2))));
        assert_eq!(vault.value(&entry), file_opens.then(|| b64(&key(2))));
        assert_eq!(
            vault.value(&store_key::entry_name(&real)),
            Some(b64(&key(1)))
        );
    }
}

#[cfg(unix)]
#[test]
fn a_read_only_link_directory_reports_the_retained_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let folder = dir.path().join("links");
    std::fs::create_dir(&folder).unwrap();
    let link = folder.join("link.json");
    symlink(&real, &link).unwrap();
    write_key_file(&link, &key(1));
    let vault = FakeVault::default();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).unwrap();
    let writable = std::fs::write(folder.join("probe"), b"").is_ok();
    let result = store_key::resolve(&link, Some(&vault), true);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();

    let moved = result.unwrap();
    assert!(opens(&real, &moved.key));
    if !writable {
        assert!(matches!(
            moved.notices.as_slice(),
            [Notice::Migrated, Notice::KeyFileKept(_)]
        ));
        assert_eq!(key_file(&link), Some(b64(&key(1))));
    }
}

#[test]
fn a_locked_vault_does_not_hide_a_working_legacy_key_file() {
    for in_use in [false, true] {
        let dir = tempdir().unwrap();
        let real = sealed_store(dir.path(), &key(1));
        let link = dir.path().join("link.json");
        symlink(&real, &link).unwrap();
        write_key_file(&link, &key(1));
        let vault = FakeVault {
            get_fails: Some("locked"),
            ..Default::default()
        };

        let resolved = store_key::resolve(&link, Some(&vault), in_use).unwrap();
        assert!(opens(&real, &resolved.key));
        assert_eq!(key_file(&link), Some(b64(&key(1))));
        assert_eq!(key_file(&real), None);
        assert!(vault.entries.lock().unwrap().is_empty());
    }
}

#[test]
fn failed_vault_confirmation_keeps_the_link_reopenable() {
    use std::sync::atomic::Ordering;

    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    let legacy = store_key::legacy_entry_name(&link);
    let vault = FakeVault {
        garbles: true,
        ..Default::default()
    };
    vault.put(&legacy, &b64(&key(1)));

    for attempt in 0..2 {
        let reads = vault.gets.load(Ordering::SeqCst);
        let resolved = store_key::resolve(&link, Some(&vault), true).unwrap();
        assert!(opens(&real, &resolved.key));
        assert_eq!(vault.value(&legacy), Some(b64(&key(1))));
        if attempt == 1 {
            // Reopening needs at most one lookup each for the target and the legacy entry.
            assert!(vault.gets.load(Ordering::SeqCst) <= reads + 2);
            assert_eq!(vault.sets.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn a_failed_file_copy_does_not_hide_the_working_legacy_entry() {
    let dir = tempdir().unwrap();
    let real = sealed_store(dir.path(), &key(1));
    let link = dir.path().join("link.json");
    symlink(&real, &link).unwrap();
    let vault = Arc::new(FakeVault {
        off_by_default: true,
        ..Default::default()
    });
    let legacy = store_key::legacy_entry_name(&link);
    vault.put(&legacy, &b64(&key(1)));
    // Simulate a target file left behind by an unconfirmed copy.
    write_key_file(&real, &key(9));

    let opened = store_key::load(&link, Some(vault.clone())).await.unwrap();
    assert!(opens(&real, &opened));
    assert_eq!(vault.value(&legacy), Some(b64(&key(1))));
    assert_eq!(key_file(&real), Some(b64(&key(9))));
}

#[tokio::test]
async fn switching_the_linked_store_directory_requires_reopening() {
    let dir = tempdir().unwrap();
    let first = dir.path().join("before");
    let second = dir.path().join("after");
    let active = dir.path().join("active");
    let link = dir.path().join("profile.json");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    symlink(&first, &active).unwrap();
    symlink(active.join("store.json"), &link).unwrap();
    let store = FileTokenStore::open(&link, None).await.unwrap();
    store
        .upsert(sample_credential("first", "sample"))
        .await
        .unwrap();
    let direct = FileTokenStore::open(&active.join("store.json"), None)
        .await
        .unwrap();
    let original = std::fs::read(first.join("store.json")).unwrap();

    std::fs::remove_file(&active).unwrap();
    symlink(&second, &active).unwrap();
    for opened in [&store, &direct] {
        assert!(opened.remove("first").await.is_err());
        assert_eq!(opened.list_providers().await, ["first"]);
    }
    assert_eq!(std::fs::read(first.join("store.json")).unwrap(), original);
    assert!(std::fs::read_dir(&second).unwrap().next().is_none());
}

#[tokio::test]
async fn a_retargeted_link_does_not_receive_writes_with_the_old_key() {
    let dir = tempdir().unwrap();
    let link = dir.path().join("link.json");
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    symlink(&first, &link).unwrap();
    let store = FileTokenStore::open(&link, None).await.unwrap();
    store
        .upsert(sample_credential("first", "sample"))
        .await
        .unwrap();
    let original = std::fs::read(&first).unwrap();

    std::fs::remove_file(&link).unwrap();
    symlink(&second, &link).unwrap();
    assert!(store
        .upsert(sample_credential("other", "sample"))
        .await
        .is_err());
    assert!(!second.exists());
    assert_eq!(std::fs::read(&first).unwrap(), original);
    assert_eq!(store.list_providers().await, ["first"]);

    std::fs::write(&second, []).unwrap();
    assert!(store.remove("first").await.is_err());
    assert_eq!(std::fs::metadata(second).unwrap().len(), 0);
    assert_eq!(store.list_providers().await, ["first"]);
}
