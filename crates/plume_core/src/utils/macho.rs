use std::fs;
use std::path::Path;

use apple_codesign::{MachFile, MachOBinary, UniversalBinaryBuilder};
use goblin::mach::{
    MachO as GoblinMachO,
    load_command::{
        CommandVariant, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB,
        LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
    },
};
use plist::{Dictionary, Value};

use crate::Error;

/// Represents a Mach-O file and its entitlements.
pub struct MachO {
    data: Vec<u8>,
    path: std::path::PathBuf,
    entitlements: Option<Dictionary>,
}

impl MachO {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let data = fs::read(&path)?;
        let macho_file = MachFile::parse(&data)?;
        let entitlements = Self::extract_entitlements(&macho_file)?;

        Ok(MachO {
            data,
            path: path.as_ref().to_path_buf(),
            entitlements,
        })
    }

    pub fn macho_file(&self) -> MachFile<'_> {
        MachFile::parse(&self.data).expect("MachO struct should contain valid data")
    }

    pub fn entitlements(&self) -> &Option<Dictionary> {
        &self.entitlements
    }

    fn extract_entitlements(macho_file: &MachFile<'_>) -> Result<Option<Dictionary>, Error> {
        macho_file.nth_macho(0)?.embedded_entitlements()
    }

    pub fn app_groups_for_entitlements(&self) -> Option<Vec<String>> {
        self.entitlements
            .as_ref()
            .and_then(|e| e.get("com.apple.security.application-groups")?.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_string().map(|s| s.to_string()))
                    .collect()
            })
    }

    fn modify_binaries<F>(&mut self, mut f: F) -> Result<(), Error>
    where
        F: FnMut(&MachOBinary<'_>) -> Result<Vec<u8>, Error>,
    {
        let macho_file = self.macho_file();

        // Rewriting a thin (single-architecture) Mach-O through the universal
        // builder wraps it in a fat container: the original slice is aligned to
        // a 16 KiB page boundary and preceded by a fat header, which grows the
        // file by a page and changes its container type. That breaks the file
        // for callers that expect to edit a thin binary in place, so preserve
        // the single-architecture layout and write the edited slice back as-is.
        if !macho_file.is_fat() {
            let binary = macho_file
                .nth_macho(0)
                .expect("thin Mach-O should contain one binary");
            let new_data = f(binary)?;
            self.data = new_data;
            fs::write(&self.path, &self.data)?;
            return Ok(());
        }

        let mut builder = UniversalBinaryBuilder::default();
        for binary in macho_file.iter_macho() {
            builder.add_binary(&f(binary)?)?;
        }
        self.data.clear();
        builder.write(&mut self.data)?;
        fs::write(&self.path, &self.data)?;
        Ok(())
    }

    pub fn add_dylib(&mut self, path: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.add_dylib_load_path(path))
    }

    pub fn replace_dylib(&mut self, old_path: &str, new_path: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.replace_dylib_load_path(old_path, new_path))
    }

    pub fn remove_dylib(&mut self, path: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.remove_dylib_load_path(path))
    }

    pub fn replace_sdk_version(&mut self, new_version: &str) -> Result<(), Error> {
        self.modify_binaries(|macho| macho.replace_sdk_version(new_version))
    }
}

#[allow(dead_code)]
pub trait MachOExt {
    fn embedded_entitlements(&self) -> Result<Option<Dictionary>, Error>;
    fn dylib_load_paths(&self) -> Result<Vec<String>, Error>;
    fn add_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error>;
    fn remove_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error>;
    fn replace_dylib_load_path(&self, old_path: &str, new_path: &str) -> Result<Vec<u8>, Error>;
    fn replace_sdk_version(&self, new_version: &str) -> Result<Vec<u8>, Error>;
}

// theres multiple binaries in MachFile, being Vec<MachOBinary>
impl<'a> MachOExt for MachOBinary<'a> {
    fn embedded_entitlements(&self) -> Result<Option<Dictionary>, Error> {
        if let Some(embedded_sig) = self.code_signature()? {
            if let Ok(Some(slot)) = embedded_sig.entitlements() {
                let value = Value::from_reader_xml(slot.to_string().as_bytes())?;
                if let Value::Dictionary(dict) = value {
                    return Ok(Some(dict));
                }
            }
        }

        Ok(None)
    }

    fn dylib_load_paths(&self) -> Result<Vec<String>, Error> {
        const DYLIB_COMMANDS: &[u32] = &[
            LC_LOAD_DYLIB,
            LC_LOAD_WEAK_DYLIB,
            LC_REEXPORT_DYLIB,
            LC_LAZY_LOAD_DYLIB,
            LC_LOAD_UPWARD_DYLIB,
        ];

        let mut paths = Vec::new();

        for load_cmd in &self.macho.load_commands {
            if DYLIB_COMMANDS.contains(&load_cmd.command.cmd()) {
                let path = match &load_cmd.command {
                    CommandVariant::LoadDylib(dylib) => {
                        extract_dylib_path(self.data, load_cmd.offset, dylib.dylib.name)
                    }
                    _ => manually_parse_dylib(self.data, load_cmd.offset),
                };
                if let Some(p) = path {
                    paths.push(p);
                }
            }
        }

        Ok(paths)
    }

    // these require rewriting the Mach-O
    fn add_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;

        let read_u32_le = |data: &[u8], offset: usize| -> u32 {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };

        let dylib_exists_in_macho = |macho: &GoblinMachO, base_offset: usize| -> bool {
            macho.load_commands.iter().any(|load_cmd| {
                if let CommandVariant::LoadDylib(dylib) = &load_cmd.command {
                    extract_dylib_path(&self.data, base_offset + load_cmd.offset, dylib.dylib.name)
                        .map_or(false, |name| name == path)
                } else {
                    manually_parse_dylib(&self.data, base_offset + load_cmd.offset)
                        .map_or(false, |name| name == path)
                }
            })
        };

        // Derive 64-bitness from the Mach-O magic rather than the CPU type:
        // x86_64 (and other 64-bit CPU types) use the same 32-byte header as
        // arm64, so keying off arm64 alone would treat those binaries as 32-bit
        // and corrupt the header/load-command offsets.
        let is_64 = macho.is_64;
        let dylib_exists = dylib_exists_in_macho(macho, 0);
        let current_sizeofcmds = read_u32_le(&self.data, 20);
        let current_ncmds = read_u32_le(&self.data, 16);

        // Create a mutable Vec<u8> so we can modify the Mach-O data in place
        let mut data = self.data.to_vec();

        // with macho.data we can clone, modify, then set the data
        // for our modified binary, then using MachO struct we can make our universal bin

        if dylib_exists {
            log::warn!("Dylib already exists in binary: {}", path);
            return Ok(data);
        }

        let header_size = if is_64 { 32 } else { 28 };

        // Calculate new load command size (must be 8-byte aligned)
        let dylib_path_len = path.len();
        let padding = (8 - ((dylib_path_len + 1) % 8)) % 8; // +1 for null terminator
        let dylib_command_size = 24 + dylib_path_len + 1 + padding; // sizeof(dylib_command) = 24

        // Find the position to insert the new load command
        let header_offset = 0;
        let load_commands_offset = header_offset + header_size;
        let sizeofcmds_offset = header_offset + 20;
        let ncmds_offset = header_offset + 16;

        // Find the first byte of real content that follows the load commands.
        //
        // This must be the smallest non-zero section file offset, not the
        // smallest segment offset: the __TEXT segment (and others) legitimately
        // start at file offset 0 because they overlap the Mach-O header and load
        // commands. Using a segment offset of 0 would make the free space look
        // like it starts at offset 0, so a new load command would be written
        // straight over the first section's code instead of into the padding
        // after the existing load commands.
        let mut first_content_offset = u64::MAX;

        for segment in &macho.segments {
            if let Ok(sections) = segment.sections() {
                for (section, _) in sections {
                    if section.offset > 0 && (section.offset as u64) < first_content_offset {
                        first_content_offset = section.offset as u64;
                    }
                }
            }
        }

        // Fall back to segment file offsets for binaries without sections (or
        // where every section lives at offset 0).
        if first_content_offset == u64::MAX {
            first_content_offset = macho
                .load_commands
                .iter()
                .filter_map(|load_cmd| match &load_cmd.command {
                    CommandVariant::Segment64(seg) if seg.filesize > 0 && seg.fileoff > 0 => {
                        Some(seg.fileoff)
                    }
                    CommandVariant::Segment32(seg) if seg.filesize > 0 && seg.fileoff > 0 => {
                        Some(seg.fileoff as u64)
                    }
                    _ => None,
                })
                .min()
                .unwrap_or(u64::MAX);
        }

        // Calculate available space
        let load_commands_end = load_commands_offset + current_sizeofcmds as usize;
        let data_start = if first_content_offset < u64::MAX {
            first_content_offset as usize
        } else {
            data.len()
        };

        let available_space = data_start.saturating_sub(load_commands_end);

        if dylib_command_size > available_space {
            return Err(Error::LoadCommandNoRoom {
                needed: dylib_command_size,
                available: available_space,
            });
        }

        // Write the new load command into the available space (no splice needed!)
        let insert_offset = load_commands_end;
        let mut new_command = Vec::new();
        new_command.extend_from_slice(&(LC_LOAD_WEAK_DYLIB as u32).to_le_bytes()); // cmd
        new_command.extend_from_slice(&(dylib_command_size as u32).to_le_bytes()); // cmdsize

        // dylib_command structure:
        // struct dylib {
        //     uint32_t name;          // offset from start of load command to start of name string
        //     uint32_t timestamp;     // date/time stamp
        //     uint32_t current_version;
        //     uint32_t compatibility_version;
        // };
        new_command.extend_from_slice(&24u32.to_le_bytes()); // name.offset (sizeof dylib_command header = 8 + 16 = 24)
        new_command.extend_from_slice(&2u32.to_le_bytes()); // timestamp
        new_command.extend_from_slice(&0x00010000u32.to_le_bytes()); // current_version (1.0.0)
        new_command.extend_from_slice(&0x00010000u32.to_le_bytes()); // compatibility_version (1.0.0)
        new_command.extend_from_slice(path.as_bytes());
        new_command.push(0); // null terminator
        new_command.extend(vec![0u8; padding]); // padding

        // Write directly into the existing padding space
        data[insert_offset..insert_offset + dylib_command_size].copy_from_slice(&new_command);

        // Update header fields
        let new_sizeofcmds = current_sizeofcmds + dylib_command_size as u32;
        let new_ncmds = current_ncmds + 1;

        data[sizeofcmds_offset..sizeofcmds_offset + 4]
            .copy_from_slice(&new_sizeofcmds.to_le_bytes());
        data[ncmds_offset..ncmds_offset + 4].copy_from_slice(&new_ncmds.to_le_bytes());

        Ok(data)
    }

    fn remove_dylib_load_path(&self, path: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let mut data = self.data.to_vec();

        let read_u32_le = |data: &[u8], offset: usize| -> u32 {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };

        let replacements: Vec<(usize, usize, usize)> = macho
            .load_commands
            .iter()
            .filter_map(|load_cmd| {
                match &load_cmd.command {
                    CommandVariant::LoadDylib(dylib) => {
                        extract_dylib_path(self.data, load_cmd.offset, dylib.dylib.name)
                    }
                    _ => manually_parse_dylib(self.data, load_cmd.offset),
                }
                .and_then(|name| {
                    if name == path {
                        let cmdsize = read_u32_le(&self.data, load_cmd.offset + 4) as usize;
                        Some((0, load_cmd.offset, cmdsize))
                    } else {
                        None
                    }
                })
            })
            .collect();

        if replacements.is_empty() {
            log::warn!("No matching dylib load commands found for path: {}", path);
            return Ok(data);
        }

        let current_sizeofcmds = read_u32_le(&self.data, 20);
        let current_ncmds = read_u32_le(&self.data, 16);
        let mut total_removed_size = 0;
        for (arch_offset, cmd_offset, cmdsize) in &replacements {
            let absolute_cmd_offset = arch_offset + cmd_offset - total_removed_size;
            // Shift subsequent data to overwrite the removed command
            data.copy_within(absolute_cmd_offset + cmdsize.., absolute_cmd_offset);
            total_removed_size += cmdsize;
        }
        // Update header fields
        let new_sizeofcmds = current_sizeofcmds - total_removed_size as u32;
        let new_ncmds = current_ncmds - replacements.len() as u32;
        data[20..24].copy_from_slice(&new_sizeofcmds.to_le_bytes());
        data[16..20].copy_from_slice(&new_ncmds.to_le_bytes());
        data.truncate(20 + new_sizeofcmds as usize);

        Ok(data)
    }

    fn replace_dylib_load_path(&self, old_path: &str, new_path: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let mut data = self.data.to_vec();

        const DYLIB_COMMANDS: &[u32] = &[
            LC_LOAD_DYLIB,
            LC_LOAD_WEAK_DYLIB,
            LC_REEXPORT_DYLIB,
            LC_LAZY_LOAD_DYLIB,
            LC_LOAD_UPWARD_DYLIB,
        ];

        let read_u32_le = |data: &[u8], offset: usize| -> u32 {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };

        let find_dylib_matches = |macho: &GoblinMachO, base_offset: usize| -> Vec<(usize, usize)> {
            macho
                .load_commands
                .iter()
                .filter(|load_cmd| DYLIB_COMMANDS.contains(&load_cmd.command.cmd()))
                .filter_map(|load_cmd| {
                    // Try to extract the path, first from LoadDylib variant, then manually
                    let path = match &load_cmd.command {
                        goblin::mach::load_command::CommandVariant::LoadDylib(dylib) => {
                            extract_dylib_path(
                                &self.data,
                                base_offset + load_cmd.offset,
                                dylib.dylib.name,
                            )
                        }
                        _ => manually_parse_dylib(&self.data, base_offset + load_cmd.offset),
                    }?;

                    if path == old_path {
                        let cmdsize =
                            read_u32_le(&self.data, base_offset + load_cmd.offset + 4) as usize;
                        return Some((load_cmd.offset, cmdsize));
                    }
                    None
                })
                .collect()
        };

        let replacements: Vec<(usize, usize, usize)> = find_dylib_matches(macho, 0)
            .into_iter()
            .map(|(offset, size)| (0, offset, size))
            .collect();

        if replacements.is_empty() {
            log::warn!(
                "No matching dylib load commands found for path: {}",
                old_path
            );
            return Ok(data);
        }

        for (arch_offset, cmd_offset, cmdsize) in &replacements {
            let absolute_cmd_offset = arch_offset + cmd_offset;
            let dylib_name_offset = absolute_cmd_offset + 24; // sizeof(dylib_command)
            let available_space = cmdsize - 24;

            let new_path_len = new_path.len();
            let old_path_len = old_path.len();
            let new_padding = (8 - ((new_path_len + 1) % 8)) % 8;
            let required_space = new_path_len + 1 + new_padding;

            if required_space > available_space {
                return Err(Error::Parse);
            }

            // Only zero out the space we're actually using (old path + its null terminator + old padding)
            let old_padding = (8 - ((old_path_len + 1) % 8)) % 8;
            let old_total_size = old_path_len + 1 + old_padding;
            for i in 0..old_total_size.min(available_space) {
                data[dylib_name_offset + i] = 0;
            }

            // Write new path and null terminator
            data[dylib_name_offset..dylib_name_offset + new_path_len]
                .copy_from_slice(new_path.as_bytes());
            // Null terminator is already written by the zeroing above, padding bytes are also zeros
        }

        Ok(data)
    }

    fn replace_sdk_version(&self, new_version: &str) -> Result<Vec<u8>, Error> {
        let macho = &self.macho;
        let mut data = self.data.to_vec();

        let version_parts: Vec<&str> = new_version.split('.').collect();
        if version_parts.len() != 3 {
            return Err(Error::Parse);
        }
        let major: u32 = version_parts[0].parse().map_err(|_| Error::Parse)?;
        let minor: u32 = version_parts[1].parse().map_err(|_| Error::Parse)?;
        let patch: u32 = version_parts[2].parse().map_err(|_| Error::Parse)?;
        let new_version_encoded = (major << 16) | (minor << 8) | patch;

        for load_cmd in &macho.load_commands {
            if load_cmd.command.cmd() == goblin::mach::load_command::LC_BUILD_VERSION {
                let sdk_offset = load_cmd.offset + 16;

                if sdk_offset + 4 > data.len() {
                    return Err(Error::Parse);
                }

                data[sdk_offset..sdk_offset + 4]
                    .copy_from_slice(&new_version_encoded.to_le_bytes());
            }
        }

        Ok(data)
    }
}

fn extract_dylib_path(
    file_data: &[u8],
    load_cmd_offset: usize,
    name_offset_rel: u32,
) -> Option<String> {
    let name_offset = load_cmd_offset + name_offset_rel as usize;
    if name_offset >= file_data.len() {
        return None;
    }

    let mut end = name_offset;
    while end < file_data.len() && file_data[end] != 0 {
        end += 1;
    }

    std::str::from_utf8(&file_data[name_offset..end])
        .ok()
        .map(|s| s.to_string())
}

// TODO: our custom ones need manual parsing?
fn manually_parse_dylib(file_data: &[u8], load_cmd_offset: usize) -> Option<String> {
    if load_cmd_offset + 12 > file_data.len() {
        return None;
    }

    let name_offset_field = u32::from_le_bytes([
        file_data[load_cmd_offset + 8],
        file_data[load_cmd_offset + 9],
        file_data[load_cmd_offset + 10],
        file_data[load_cmd_offset + 11],
    ]);

    extract_dylib_path(file_data, load_cmd_offset, name_offset_field)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal 64-bit arm64 Mach-O builder used to exercise load-command editing
    // without shipping a binary fixture.
    //
    // Layout: header -> LC_SEGMENT_64(__TEXT, one __text section) ->
    // LC_SEGMENT_64(__LINKEDIT) -> LC_CODE_SIGNATURE, followed by `slack` bytes
    // of padding, the __text bytes, and a minimal (empty) SuperBlob.
    const TEXT_LEN: usize = 0x40;
    const SUPERBLOB_LEN: usize = 64;

    fn text_bytes() -> Vec<u8> {
        (0..TEXT_LEN as u8).collect()
    }

    fn build_macho(slack: usize) -> Vec<u8> {
        let mut data = Vec::new();

        let seg_text_cmdsize: u32 = 72 + 80;
        let seg_link_cmdsize: u32 = 72;
        let sig_cmdsize: u32 = 16;
        let sizeofcmds = seg_text_cmdsize + seg_link_cmdsize + sig_cmdsize;
        let loadcmds_end = 32 + sizeofcmds as usize;
        let text_off = loadcmds_end + slack;
        let link_off = text_off + TEXT_LEN;
        let filesize = link_off + SUPERBLOB_LEN;

        // Mach header (64-bit little endian).
        data.extend_from_slice(&0xfeedfacfu32.to_le_bytes()); // magic
        data.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // cputype arm64
        data.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        data.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        data.extend_from_slice(&3u32.to_le_bytes()); // ncmds
        data.extend_from_slice(&sizeofcmds.to_le_bytes()); // sizeofcmds
        data.extend_from_slice(&0u32.to_le_bytes()); // flags
        data.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // __TEXT segment.
        data.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        data.extend_from_slice(&seg_text_cmdsize.to_le_bytes());
        data.extend_from_slice(&fixed_name("__TEXT"));
        data.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
        data.extend_from_slice(&0x4000u64.to_le_bytes()); // vmsize
        data.extend_from_slice(&0u64.to_le_bytes()); // fileoff
        data.extend_from_slice(&(link_off as u64).to_le_bytes()); // filesize
        data.extend_from_slice(&5u32.to_le_bytes()); // maxprot
        data.extend_from_slice(&5u32.to_le_bytes()); // initprot
        data.extend_from_slice(&1u32.to_le_bytes()); // nsects
        data.extend_from_slice(&0u32.to_le_bytes()); // flags

        // __text section.
        data.extend_from_slice(&fixed_name("__text"));
        data.extend_from_slice(&fixed_name("__TEXT"));
        data.extend_from_slice(&(0x1_0000_0000u64 + text_off as u64).to_le_bytes()); // addr
        data.extend_from_slice(&(TEXT_LEN as u64).to_le_bytes()); // size
        data.extend_from_slice(&(text_off as u32).to_le_bytes()); // offset
        data.extend_from_slice(&2u32.to_le_bytes()); // align
        data.extend_from_slice(&0u32.to_le_bytes()); // reloff
        data.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        data.extend_from_slice(&0x8000_0400u32.to_le_bytes()); // flags
        data.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        data.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        data.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        // __LINKEDIT segment.
        data.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        data.extend_from_slice(&seg_link_cmdsize.to_le_bytes());
        data.extend_from_slice(&fixed_name("__LINKEDIT"));
        data.extend_from_slice(&0x1_0000_4000u64.to_le_bytes()); // vmaddr
        data.extend_from_slice(&0x4000u64.to_le_bytes()); // vmsize
        data.extend_from_slice(&(link_off as u64).to_le_bytes()); // fileoff
        data.extend_from_slice(&(SUPERBLOB_LEN as u64).to_le_bytes()); // filesize
        data.extend_from_slice(&1u32.to_le_bytes()); // maxprot
        data.extend_from_slice(&1u32.to_le_bytes()); // initprot
        data.extend_from_slice(&0u32.to_le_bytes()); // nsects
        data.extend_from_slice(&0u32.to_le_bytes()); // flags

        // LC_CODE_SIGNATURE.
        data.extend_from_slice(&0x1du32.to_le_bytes()); // LC_CODE_SIGNATURE
        data.extend_from_slice(&sig_cmdsize.to_le_bytes());
        data.extend_from_slice(&(link_off as u32).to_le_bytes()); // dataoff
        data.extend_from_slice(&(SUPERBLOB_LEN as u32).to_le_bytes()); // datasize

        assert_eq!(data.len(), loadcmds_end);
        data.resize(text_off, 0); // padding / slack
        data.extend_from_slice(&text_bytes());
        // Minimal SuperBlob: magic, length, count=0, padded.
        data.extend_from_slice(&0xfade0cc0u32.to_be_bytes());
        data.extend_from_slice(&12u32.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.resize(filesize, 0);

        data
    }

    fn fixed_name(name: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..name.len()].copy_from_slice(name.as_bytes());
        out
    }

    fn text_offset(data: &[u8]) -> usize {
        // __text immediately follows the load commands + slack; derive it from
        // the first section in the __TEXT segment.
        let macho = goblin::mach::MachO::parse(data, 0).expect("parse");
        for segment in &macho.segments {
            for (section, _) in segment.sections().expect("sections") {
                if section.name().ok() == Some("__text") {
                    return section.offset as usize;
                }
            }
        }
        panic!("no __text section");
    }

    fn weak_dylib_count(data: &[u8]) -> usize {
        let macho = goblin::mach::MachO::parse(data, 0).expect("parse");
        macho
            .load_commands
            .iter()
            .filter(|lc| lc.command.cmd() == LC_LOAD_WEAK_DYLIB)
            .count()
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("plume_macho_{tag}_{}.macho", uuid::Uuid::new_v4()))
    }

    #[test]
    fn add_dylib_preserves_thin_layout_and_code() {
        let path = temp_path("thin");
        fs::write(&path, build_macho(256)).expect("write fixture");
        let before = fs::read(&path).unwrap();
        let text_off = text_offset(&before);
        let expected_code = text_bytes();

        let mut macho = MachO::new(&path).expect("load");
        macho.add_dylib("@rpath/libtest.dylib").expect("add dylib");

        let after = fs::read(&path).unwrap();
        let _ = fs::remove_file(&path);

        // Must stay a thin Mach-O, not a fat/universal container.
        assert_ne!(&after[..4], &[0xca, 0xfe, 0xba, 0xbe], "rewrapped as fat");
        // The __text machine code must be untouched.
        assert_eq!(
            &after[text_off..text_off + TEXT_LEN],
            expected_code.as_slice()
        );
        // And the new load command must be present.
        assert_eq!(weak_dylib_count(&after), 1);
    }

    #[test]
    fn add_dylib_errors_instead_of_corrupting_without_room() {
        let path = temp_path("noroom");
        fs::write(&path, build_macho(0)).expect("write fixture");
        let before = fs::read(&path).unwrap();
        let text_off = text_offset(&before);
        let expected_code = text_bytes();

        let mut macho = MachO::new(&path).expect("load");
        let err = macho.add_dylib("@rpath/libtest.dylib").unwrap_err();
        assert!(
            matches!(err, Error::LoadCommandNoRoom { .. }),
            "expected LoadCommandNoRoom, got {err:?}"
        );

        let after = fs::read(&path).unwrap();
        let _ = fs::remove_file(&path);

        // Nothing was written: the file is byte-for-byte unchanged.
        assert_eq!(before, after);
        assert_eq!(
            &after[text_off..text_off + TEXT_LEN],
            expected_code.as_slice()
        );
    }
}
