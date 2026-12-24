use std::borrow::Cow;
use std::{
    fs::{self},
    io::{self, BufReader, Read},
    path::{Component, Path, PathBuf},
};

use crate::decompressors::utils::normalize_mode;
use crate::{DecompressError, ExtractOpts};
use tar::Archive;

pub fn tar_list(out: &mut Archive<Box<dyn Read>>) -> Result<Vec<String>, DecompressError> {
    Ok(out
        .entries()?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(tar::Entry::path)
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>())
}

pub fn tar_extract(
    out: &mut Archive<Box<dyn Read>>,
    to: &Path,
    opts: &ExtractOpts,
) -> Result<Vec<String>, DecompressError> {
    let mut files = vec![];
    if !to.exists() {
        fs::create_dir_all(to)?;
    }

    // alternative impl: just unpack, and then mv everything back X levels
    for entry in out.entries()? {
        let entry = entry?;
        let filepath = entry.path()?;

        // strip prefixed components. this can be 0 parts, in which case strip does not happen.
        // it's done for when archives contain an enclosing folder
        let filepath = filepath.components().skip(opts.strip).collect::<PathBuf>();

        // an entry must not leave the target folder
        if filepath.components().any(|component| match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(..) => true,
            Component::Normal(..) | Component::CurDir => false,
        }) {
            continue;
        }

        // because we potentially stripped a component, we may have an empty path, in which case
        // the joined target will be identical to the target folder
        // we take this approach to avoid hardcoding a check against empty ""
        let outpath = to.join(filepath);
        if to == outpath {
            continue;
        }

        if !(opts.filter)(outpath.as_path()) {
            continue;
        }

        let outpath: Cow<'_, Path> = (opts.map)(outpath.as_path());

        if entry.header().entry_type() != tar::EntryType::Directory {
            if let Some(p) = outpath.parent() {
                if !p.exists() {
                    fs::create_dir_all(p)?;
                }
            }

            let mut outfile = fs::File::create(&outpath)?;

            #[cfg(unix)]
            let h = entry.header().mode();

            io::copy(&mut BufReader::new(entry), &mut outfile)?;
            files.push(outpath.to_string_lossy().to_string());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(mode) = h {
                    let mode = normalize_mode(mode);
                    fs::set_permissions(&outpath, fs::Permissions::from_mode(mode))?;
                }
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExtractOptsBuilder;

    #[test]
    fn entries_outside_the_target_are_skipped() {
        let mut builder = tar::Builder::new(Vec::new());
        for name in ["./dir/a.txt", "../b.txt", "dir/../../c.txt"] {
            let mut header = tar::Header::new_old();
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(4);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &b"text"[..]).unwrap();
        }
        let data: Box<dyn Read> = Box::new(io::Cursor::new(builder.into_inner().unwrap()));

        let root = std::env::temp_dir().join(format!("decompress-{}", std::process::id()));
        let to = root.join("out");
        let opts = ExtractOptsBuilder::default().build().unwrap();
        let files = tar_extract(&mut Archive::new(data), &to, &opts).unwrap();
        let outside = root.join("b.txt").exists() || root.join("c.txt").exists();
        fs::remove_dir_all(&root).unwrap();

        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("a.txt"));
        assert!(!outside);
    }
}
