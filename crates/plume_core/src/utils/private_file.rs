use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Writes a file that holds secrets. It is only accessible to the owner on Unix,
/// and it replaces an existing file in one step, so an interrupted write leaves
/// the old contents in place. A file that cannot be replaced, for example because
/// it is a mount point, is written directly.
pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let temp_path = path.with_file_name(format!(".{}.tmp", uuid::Uuid::new_v4()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let result = options.open(&temp_path).and_then(|mut file| {
        file.write_all(contents.as_ref())?;
        file.sync_all()?;
        fs::rename(&temp_path, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
        return fs::write(path, contents);
    }
    Ok(())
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
}
