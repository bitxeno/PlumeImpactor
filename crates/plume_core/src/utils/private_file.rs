use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Writes a file that holds secrets. It is only accessible to the owner on Unix,
/// and it replaces an existing file in one step, so an interrupted write leaves
/// the old contents in place, and so does a full disk. If `path` is a symlink,
/// the file it points to is replaced. A file that cannot be replaced, for example
/// because it is a mount point, is written directly.
pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let contents = contents.as_ref();
    let path = &follow_symlinks(path);
    let temp_path = path.with_file_name(format!(".{}.tmp", uuid::Uuid::new_v4()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = match options.open(&temp_path) {
        Ok(file) => file,
        Err(err) => return write_directly(path, contents, err),
    };
    let result = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            fs::rename(&temp_path, path).or_else(|err| write_directly(path, contents, err))
        });
    // Only still there if it was not renamed.
    let _ = fs::remove_file(&temp_path);
    result
}

/// Writes a file that could not be replaced because of `err`. This empties it
/// first, so not on a full disk.
fn write_directly(path: &Path, contents: &[u8], err: io::Error) -> io::Result<()> {
    match err.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Err(err),
        _ => fs::write(path, contents),
    }
}

/// Unlike `fs::canonicalize`, this also works if the file does not exist yet.
fn follow_symlinks(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    // Linux gives up after 40 as well.
    for _ in 0..40 {
        let Ok(target) = fs::read_link(&path) else {
            break;
        };
        path = path.with_file_name("").join(target);
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_the_file_and_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("plume-private-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("accounts.json");
        fs::write(&path, "a longer old value").unwrap();

        write_private(&path, "new").unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        let entries = fs::read_dir(&dir).unwrap().count();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&path).unwrap().permissions().mode() & 0o777
        };
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(contents, "new");
        assert_eq!(entries, 1);
        #[cfg(unix)]
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn replaces_the_file_a_symlink_points_to() {
        let dir = std::env::temp_dir().join(format!("plume-private-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("elsewhere")).unwrap();
        let target = dir.join("elsewhere/accounts.json");
        let link = dir.join("accounts.json");
        fs::write(&target, "old").unwrap();
        std::os::unix::fs::symlink("elsewhere/accounts.json", &link).unwrap();

        write_private(&link, "new").unwrap();

        let is_symlink = fs::symlink_metadata(&link).unwrap().is_symlink();
        let contents = fs::read_to_string(&target).unwrap();
        let entries = fs::read_dir(dir.join("elsewhere")).unwrap().count();
        fs::remove_dir_all(&dir).unwrap();

        assert!(is_symlink);
        assert_eq!(contents, "new");
        assert_eq!(entries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn creates_the_file_a_symlink_points_to() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("plume-private-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("elsewhere")).unwrap();
        let target = dir.join("elsewhere/accounts.json");
        let link = dir.join("accounts.json");
        symlink("elsewhere/other", &link).unwrap();
        symlink("accounts.json", dir.join("elsewhere/other")).unwrap();

        write_private(&link, "new").unwrap();

        let is_symlink = fs::symlink_metadata(&link).unwrap().is_symlink();
        let contents = fs::read_to_string(&target).unwrap();
        let mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        fs::remove_dir_all(&dir).unwrap();

        assert!(is_symlink);
        assert_eq!(contents, "new");
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_full_disk_leaves_the_file_alone() {
        let path = std::env::temp_dir().join(format!("plume-private-{}", uuid::Uuid::new_v4()));
        fs::write(&path, "old").unwrap();
        let write = |kind: io::ErrorKind| {
            let result = write_directly(&path, b"new", kind.into());
            (result.is_ok(), fs::read_to_string(&path).unwrap())
        };

        let full = write(io::ErrorKind::StorageFull);
        let quota = write(io::ErrorKind::QuotaExceeded);
        let mount_point = write(io::ErrorKind::ResourceBusy);
        fs::remove_file(&path).unwrap();

        assert_eq!(full, (false, "old".to_string()));
        assert_eq!(quota, (false, "old".to_string()));
        assert_eq!(mount_point, (true, "new".to_string()));
    }
}
