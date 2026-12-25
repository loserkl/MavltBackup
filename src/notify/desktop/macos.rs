use super::{wait_for_command, Action, DesktopError, Outcome, Receipt};
use crate::platform::{create_private_dir_all, create_private_file};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::process::Command;
use uuid::Uuid;

macro_rules! resource {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!(
                env!("OUT_DIR"),
                "/MavltBackup.app/Contents/",
                $name
            )),
        )
    };
}

const RESOURCES: &[(&str, &[u8])] = &[
    resource!("MacOS/MavltBackup"),
    resource!("Info.plist"),
    resource!("Resources/MavltBackup.icns"),
    resource!("_CodeSignature/CodeResources"),
];

fn private_directory(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    // SAFETY: `libc::geteuid()` is a thread-safe POSIX syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

// Publish only a complete, signed bundle. Concurrent launches can share the
// same immutable version. Never execute a stale or substituted cached helper.
fn install(root: &Path) -> io::Result<PathBuf> {
    create_private_dir_all(root)?;
    private_directory(root)?;
    let mut hasher = Sha256::new();
    for &(name, bytes) in RESOURCES {
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let version = hex::encode(hasher.finalize());
    let dir = root.join(&version[..20]);
    let app = dir.join("MavltBackup.app");
    if !dir.try_exists()? {
        let temp = root.join(Uuid::new_v4().to_string());
        let publish = || -> io::Result<()> {
            let contents = temp.join("MavltBackup.app/Contents");
            for &(name, bytes) in RESOURCES {
                let file = contents.join(name);
                let parent = file.parent().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "missing notification asset parent",
                    )
                })?;
                create_private_dir_all(parent)?;
                let mut out = create_private_file(&file)?;
                out.write_all(bytes)?;
                if name.starts_with("MacOS/") {
                    out.set_permissions(fs::Permissions::from_mode(0o700))?;
                }
            }
            fs::rename(&temp, &dir)
        };
        if let Err(err) = publish() {
            let _ = fs::remove_dir_all(&temp);
            if !dir.try_exists()? {
                return Err(err);
            }
        }
    }
    private_directory(&dir)?;
    private_directory(&app)?;
    let contents = app.join("Contents");
    private_directory(&contents)?;
    for &(name, bytes) in RESOURCES {
        let path = contents.join(name);
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing notification asset parent",
            )
        })?;
        private_directory(parent)?;
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.len() != bytes.len() as u64 || fs::read(path)? != bytes {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(app)
}

struct Reply(PathBuf);
impl Drop for Reply {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) async fn send(action: Action, title: &str, subtitle: &str, body: &str) -> Outcome {
    let (app, reply) = tokio::task::spawn_blocking(|| -> io::Result<_> {
        let root = dirs::home_dir()
            .ok_or(io::ErrorKind::NotFound)?
            .join("Library/Application Support/mavltbackup/Notifications");
        let app = install(&root)?;
        let path = root.join(format!("{}.result", Uuid::new_v4()));
        create_private_file(&path)?;
        Ok((app, Reply(path)))
    })
    .await
    .map_err(|_| DesktopError::Unavailable)?
    .map_err(|_| DesktopError::Unavailable)?;

    // LaunchServices supplies an application identity in the user's GUI session.
    // open(1) only reports launch success. Require the app's own completion reply.
    let mut cmd = Command::new("/usr/bin/open");
    cmd.args(["-n", "-g", "-W", "--stdout"])
        .arg(&reply.0)
        .arg(app)
        .arg("--args");
    match action {
        Action::Status => cmd.arg("status"),
        Action::Authorize => cmd.arg("authorize"),
        Action::Test => cmd.args(["test", title, subtitle, body]),
        Action::Send => cmd.args(["send", title, subtitle, body]),
    };
    let timeout = match action {
        Action::Authorize | Action::Test => 65,
        Action::Send | Action::Status => 12,
    };
    wait_for_command(&mut cmd, timeout)
        .await
        .map_err(|err| match err {
            DesktopError::Failed => DesktopError::Unavailable,
            other => other,
        })?;
    let code = fs::read_to_string(&reply.0).map_err(|_| DesktopError::Unavailable)?;
    receipt(action, code.trim())
}

fn receipt(action: Action, code: &str) -> Outcome {
    match code {
        "authorized" if matches!(action, Action::Status | Action::Authorize) => {
            Ok(Receipt::Authorized)
        }
        "delivered" if action == Action::Test => Ok(Receipt::Delivered),
        "accepted" if matches!(action, Action::Send | Action::Test) => Ok(Receipt::Accepted),
        "quiet" => Ok(Receipt::Quiet),
        "denied" => Err(DesktopError::Denied),
        "not_determined" => Err(DesktopError::NotDetermined),
        "timeout" => Err(DesktopError::Timeout),
        "submit_failed" => Err(DesktopError::Failed),
        _ => Err(DesktopError::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_notification_receipts_distinguish_permission_and_delivery() {
        assert_eq!(
            receipt(Action::Authorize, "authorized"),
            Ok(Receipt::Authorized)
        );
        assert_eq!(
            receipt(Action::Test, "authorized"),
            Err(DesktopError::Unavailable)
        );
        assert_eq!(
            receipt(Action::Status, "accepted"),
            Err(DesktopError::Unavailable)
        );
        assert_eq!(
            receipt(Action::Status, "authorized"),
            Ok(Receipt::Authorized)
        );
        assert_eq!(
            receipt(Action::Status, "not_determined"),
            Err(DesktopError::NotDetermined)
        );
        assert_eq!(receipt(Action::Test, "accepted"), Ok(Receipt::Accepted));
        assert_eq!(receipt(Action::Test, "delivered"), Ok(Receipt::Delivered));
        assert_eq!(receipt(Action::Send, "quiet"), Ok(Receipt::Quiet));
        assert_eq!(
            receipt(Action::Send, "not_determined"),
            Err(DesktopError::NotDetermined)
        );
        assert_eq!(receipt(Action::Test, "denied"), Err(DesktopError::Denied));
        assert_eq!(receipt(Action::Test, "timeout"), Err(DesktopError::Timeout));
        assert_eq!(
            receipt(Action::Test, "submit_failed"),
            Err(DesktopError::Failed)
        );
        assert_eq!(receipt(Action::Test, ""), Err(DesktopError::Unavailable));
    }

    #[test]
    fn embedded_mac_notification_app_is_signed_and_checked_before_reuse() {
        let root = tempfile::tempdir().unwrap();
        let app = install(root.path()).unwrap();
        assert_eq!(install(root.path()).unwrap(), app);
        assert!(std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&app)
            .status()
            .unwrap()
            .success());
        fs::write(app.join("Contents/Info.plist"), b"replaced").unwrap();
        assert_eq!(
            install(root.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
