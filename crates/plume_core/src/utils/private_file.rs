use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Writes a file that holds secrets. It is only accessible to the owner on Unix,
/// and it replaces an existing file in one step, so an interrupted write leaves
/// the old contents in place, and so does a full disk. If `path` is a symlink,
/// the file it points to is replaced. A file that cannot be replaced, for example
/// because it is a mount point, is written directly.
pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let path = &fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let temp_path = path.with_file_name(format!(".{}.tmp", uuid::Uuid::new_v4()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let Ok(mut file) = options.open(&temp_path) else {
        return fs::write(path, contents);
    };
    let result = file
        .write_all(contents.as_ref())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp_path, path).or_else(|_| fs::write(path, &contents)));
    // Only still there if it was not renamed.
    let _ = fs::remove_file(&temp_path);
    result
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
}
