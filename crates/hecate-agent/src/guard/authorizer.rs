use anyhow::Result;
use hecate_protocol::policy::{GuardPointPolicy, PermissionAction, SubjectType};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ProcessContext {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub binary_path: String,
    pub binary_sha256: String,
}

impl ProcessContext {
    pub fn current() -> Self {
        #[cfg(unix)]
        let (pid, uid, gid) = unsafe {
            (
                libc::getpid() as u32,
                libc::getuid() as u32,
                libc::getgid() as u32,
            )
        };
        #[cfg(not(unix))]
        let (pid, uid, gid) = (0, 1000, 1000);

        let binary_path = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let binary_sha256 = Self::hash_file(&binary_path).unwrap_or_default();

        Self {
            pid,
            uid,
            gid,
            binary_path,
            binary_sha256,
        }
    }

    /// Build a `ProcessContext` for a target command binary (resolving `$PATH` and hashing the target executable).
    pub fn for_command(command: &str) -> Self {
        let mut ctx = Self::current();
        if let Some(resolved) = Self::resolve_command_path(command) {
            let resolved_str = resolved.to_string_lossy().to_string();
            ctx.binary_sha256 = Self::hash_file(&resolved_str).unwrap_or_default();
            ctx.binary_path = resolved_str;
        } else {
            ctx.binary_path = command.to_string();
            ctx.binary_sha256 = String::new();
        }
        ctx
    }

    /// Resolve a command name to its executable path via direct path or `$PATH`.
    pub fn resolve_command_path(command: &str) -> Option<PathBuf> {
        let cmd_path = Path::new(command);
        if cmd_path.components().count() > 1 || cmd_path.is_absolute() {
            return cmd_path.canonicalize().ok().or_else(|| {
                if cmd_path.is_file() {
                    Some(cmd_path.to_path_buf())
                } else {
                    None
                }
            });
        }

        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(command);
            if candidate.is_file() {
                return candidate.canonicalize().ok().or(Some(candidate));
            }
        }
        None
    }

    pub fn hash_file(path: &str) -> Result<String> {
        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 8192];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Resolve a Unix UID to its system username via `/etc/passwd` (no wildcard fallback).
pub fn resolve_username_for_uid(uid: u32) -> Option<String> {
    if let Ok(file) = File::open("/etc/passwd") {
        let reader = BufReader::new(file);
        let uid_str = uid.to_string();
        for line in reader.lines().map_while(Result::ok) {
            let mut parts = line.split(':');
            let username = parts.next();
            let _pw = parts.next();
            let line_uid = parts.next();
            if let (Some(name), Some(u)) = (username, line_uid)
                && u == uid_str
                && !name.is_empty()
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

pub struct Authorizer;

impl Authorizer {
    pub fn action_matches(rule_action: PermissionAction, requested: PermissionAction) -> bool {
        match (rule_action, requested) {
            (_, PermissionAction::ActionUnspecified) => true,
            (
                PermissionAction::ActionReadWrite,
                PermissionAction::ActionRead
                | PermissionAction::ActionWrite
                | PermissionAction::ActionReadWrite
                | PermissionAction::ActionList,
            ) => true,
            (
                PermissionAction::ActionAuditOnly,
                PermissionAction::ActionAuditOnly
                | PermissionAction::ActionRead
                | PermissionAction::ActionList,
            ) => true,
            (
                PermissionAction::ActionRead,
                PermissionAction::ActionRead | PermissionAction::ActionList,
            ) => true,
            (PermissionAction::ActionWrite, PermissionAction::ActionWrite) => true,
            (PermissionAction::ActionList, PermissionAction::ActionList) => true,
            (PermissionAction::ActionKeyRotation, PermissionAction::ActionKeyRotation) => true,
            (PermissionAction::ActionChown, PermissionAction::ActionChown) => true,
            (a, b) if a == b => true,
            _ => false,
        }
    }

    pub fn is_authorized(
        policy: &GuardPointPolicy,
        ctx: &ProcessContext,
        action: PermissionAction,
    ) -> (bool, Option<String>) {
        // Root containment check
        if ctx.uid == 0 && policy.deny_root_unauthorized {
            let matches_root_rule = policy.rules.iter().any(|rule| {
                rule.subjects.iter().any(|s| {
                    (s.subject_type() == SubjectType::Uid && s.identifier == "0")
                        || (s.subject_type() == SubjectType::User && s.identifier == "root")
                        || (s.subject_type() == SubjectType::BinaryHash
                            && !ctx.binary_sha256.is_empty()
                            && s.identifier.eq_ignore_ascii_case(&ctx.binary_sha256))
                }) && rule.allow
                    && Self::action_matches(rule.action(), action)
            });

            if !matches_root_rule {
                return (
                    false,
                    Some("Root access denied by deny_root_unauthorized policy".to_string()),
                );
            }
        }

        let resolved_user = resolve_username_for_uid(ctx.uid);

        // Evaluate rules
        for rule in &policy.rules {
            for subject in &rule.subjects {
                let subject_match = match subject.subject_type() {
                    SubjectType::Uid => subject.identifier == ctx.uid.to_string(),
                    SubjectType::Gid => subject.identifier == ctx.gid.to_string(),
                    SubjectType::BinaryHash => {
                        !ctx.binary_sha256.is_empty()
                            && subject.identifier.eq_ignore_ascii_case(&ctx.binary_sha256)
                    }
                    SubjectType::User => resolved_user
                        .as_deref()
                        .map(|u| u == subject.identifier)
                        .unwrap_or(false),
                    _ => false,
                };

                if subject_match {
                    if !rule.allow {
                        return (
                            false,
                            Some(format!("Explicitly denied by rule {}", rule.rule_id)),
                        );
                    }
                    if Self::action_matches(rule.action(), action) {
                        return (true, None);
                    } else {
                        return (
                            false,
                            Some(format!(
                                "Action {:?} not permitted by rule {} (allowed: {:?})",
                                action,
                                rule.rule_id,
                                rule.action()
                            )),
                        );
                    }
                }
            }
        }

        (
            false,
            Some("No matching authorization rule found for process context".to_string()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hecate_protocol::policy::{PolicyRule, PolicySubject};

    #[test]
    fn test_authorizer_rules() {
        let policy = GuardPointPolicy {
            policy_id: "gp-01".to_string(),
            policy_name: "prod".to_string(),
            target_path: "/data/secure".to_string(),
            backing_path: "/var/lib/hecate/backing".to_string(),
            key_id: "key-01".to_string(),
            deny_root_unauthorized: true,
            rules: vec![PolicyRule {
                rule_id: "rule-1000".to_string(),
                subjects: vec![PolicySubject {
                    subject_type: SubjectType::Uid as i32,
                    identifier: "1000".to_string(),
                }],
                action: PermissionAction::ActionReadWrite as i32,
                allow: true,
            }],
            policy_version: 1,
            updated_at: 0,
        };

        let authorized_ctx = ProcessContext {
            pid: 123,
            uid: 1000,
            gid: 1000,
            binary_path: "/usr/bin/app".to_string(),
            binary_sha256: "abc".to_string(),
        };

        let (allowed, _) =
            Authorizer::is_authorized(&policy, &authorized_ctx, PermissionAction::ActionRead);
        assert!(allowed);

        let unauthorized_ctx = ProcessContext {
            pid: 124,
            uid: 1001,
            gid: 1001,
            binary_path: "/usr/bin/hacker".to_string(),
            binary_sha256: "xyz".to_string(),
        };

        let (denied, _) =
            Authorizer::is_authorized(&policy, &unauthorized_ctx, PermissionAction::ActionRead);
        assert!(!denied);
    }

    #[test]
    fn test_user_subject_does_not_wildcard_match() {
        let policy = GuardPointPolicy {
            policy_id: "gp-user".to_string(),
            policy_name: "User Policy".to_string(),
            target_path: "/data/user".to_string(),
            backing_path: "/data/user_raw".to_string(),
            key_id: "key-user".to_string(),
            deny_root_unauthorized: false,
            rules: vec![PolicyRule {
                rule_id: "rule-only-alice".to_string(),
                subjects: vec![PolicySubject {
                    subject_type: SubjectType::User as i32,
                    identifier: "nonexistent_user_hecate_99999".to_string(),
                }],
                action: PermissionAction::ActionReadWrite as i32,
                allow: true,
            }],
            policy_version: 1,
            updated_at: 0,
        };

        let ctx = ProcessContext::current();
        let (allowed, _) = Authorizer::is_authorized(&policy, &ctx, PermissionAction::ActionRead);
        assert!(!allowed, "SubjectType::User must not match unrelated users");
    }

    #[test]
    fn test_for_command_hashes_target_binary_not_agent() {
        let ctx = ProcessContext::for_command("ls");
        assert!(ctx.binary_path.ends_with("ls") || ctx.binary_path.contains("coreutils"));
        assert_eq!(ctx.binary_sha256.len(), 64);
    }

    #[test]
    fn test_root_containment_deny_root_unauthorized() {
        let policy = GuardPointPolicy {
            policy_id: "gp-root-secure".to_string(),
            policy_name: "Root Guarded Path".to_string(),
            target_path: "/root/vault".to_string(),
            backing_path: "/root/vault_backing".to_string(),
            key_id: "key-root".to_string(),
            deny_root_unauthorized: true,
            rules: vec![PolicyRule {
                rule_id: "rule-app".to_string(),
                subjects: vec![PolicySubject {
                    subject_type: SubjectType::Uid as i32,
                    identifier: "1000".to_string(),
                }],
                action: PermissionAction::ActionReadWrite as i32,
                allow: true,
            }],
            policy_version: 1,
            updated_at: 0,
        };

        let root_ctx = ProcessContext {
            pid: 1,
            uid: 0,
            gid: 0,
            binary_path: "/usr/bin/cat".to_string(),
            binary_sha256: "deadbeef".to_string(),
        };

        let (allowed, reason) =
            Authorizer::is_authorized(&policy, &root_ctx, PermissionAction::ActionRead);
        assert!(!allowed);
        assert!(reason.unwrap().contains("Root access denied"));
    }

    #[test]
    fn test_binary_hash_authorization() {
        let trusted_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let policy = GuardPointPolicy {
            policy_id: "gp-hash-guard".to_string(),
            policy_name: "Hash Guard".to_string(),
            target_path: "/data/proc".to_string(),
            backing_path: "/data/proc_backing".to_string(),
            key_id: "key-hash".to_string(),
            deny_root_unauthorized: false,
            rules: vec![PolicyRule {
                rule_id: "rule-hash".to_string(),
                subjects: vec![PolicySubject {
                    subject_type: SubjectType::BinaryHash as i32,
                    identifier: trusted_hash.to_string(),
                }],
                action: PermissionAction::ActionReadWrite as i32,
                allow: true,
            }],
            policy_version: 1,
            updated_at: 0,
        };

        let valid_binary_ctx = ProcessContext {
            pid: 500,
            uid: 1000,
            gid: 1000,
            binary_path: "/usr/local/bin/trusted_app".to_string(),
            binary_sha256: trusted_hash.to_string(),
        };
        assert!(
            Authorizer::is_authorized(&policy, &valid_binary_ctx, PermissionAction::ActionRead).0
        );

        let untrusted_binary_ctx = ProcessContext {
            pid: 501,
            uid: 1000,
            gid: 1000,
            binary_path: "/usr/local/bin/untrusted_app".to_string(),
            binary_sha256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .to_string(),
        };
        assert!(
            !Authorizer::is_authorized(
                &policy,
                &untrusted_binary_ctx,
                PermissionAction::ActionRead
            )
            .0
        );
    }

    #[test]
    fn test_granular_permissions() {
        let policy = GuardPointPolicy {
            policy_id: "gp-granular".to_string(),
            policy_name: "Granular Policy".to_string(),
            target_path: "/data/sec".to_string(),
            backing_path: "/data/sec_raw".to_string(),
            key_id: "key-sec".to_string(),
            deny_root_unauthorized: false,
            rules: vec![
                PolicyRule {
                    rule_id: "rule-list".to_string(),
                    subjects: vec![PolicySubject {
                        subject_type: SubjectType::Uid as i32,
                        identifier: "1000".to_string(),
                    }],
                    action: PermissionAction::ActionList as i32,
                    allow: true,
                },
                PolicyRule {
                    rule_id: "rule-secops".to_string(),
                    subjects: vec![PolicySubject {
                        subject_type: SubjectType::Uid as i32,
                        identifier: "2000".to_string(),
                    }],
                    action: PermissionAction::ActionKeyRotation as i32,
                    allow: true,
                },
                PolicyRule {
                    rule_id: "rule-admin".to_string(),
                    subjects: vec![PolicySubject {
                        subject_type: SubjectType::Uid as i32,
                        identifier: "3000".to_string(),
                    }],
                    action: PermissionAction::ActionChown as i32,
                    allow: true,
                },
            ],
            policy_version: 1,
            updated_at: 0,
        };

        let user_ctx = ProcessContext {
            pid: 10,
            uid: 1000,
            gid: 1000,
            binary_path: "/bin/ls".to_string(),
            binary_sha256: "dummy".to_string(),
        };

        assert!(Authorizer::is_authorized(&policy, &user_ctx, PermissionAction::ActionList).0);
        assert!(!Authorizer::is_authorized(&policy, &user_ctx, PermissionAction::ActionWrite).0);
        assert!(!Authorizer::is_authorized(&policy, &user_ctx, PermissionAction::ActionChown).0);
        assert!(
            !Authorizer::is_authorized(&policy, &user_ctx, PermissionAction::ActionKeyRotation).0
        );

        let secops_ctx = ProcessContext {
            pid: 20,
            uid: 2000,
            gid: 2000,
            binary_path: "/usr/bin/vault-agent".to_string(),
            binary_sha256: "sechash".to_string(),
        };
        assert!(
            Authorizer::is_authorized(&policy, &secops_ctx, PermissionAction::ActionKeyRotation).0
        );
        assert!(!Authorizer::is_authorized(&policy, &secops_ctx, PermissionAction::ActionWrite).0);

        let admin_ctx = ProcessContext {
            pid: 30,
            uid: 3000,
            gid: 3000,
            binary_path: "/bin/chown".to_string(),
            binary_sha256: "adminhash".to_string(),
        };
        assert!(Authorizer::is_authorized(&policy, &admin_ctx, PermissionAction::ActionChown).0);
        assert!(
            !Authorizer::is_authorized(&policy, &admin_ctx, PermissionAction::ActionKeyRotation).0
        );
    }
}
