//! OmniFS Core - Universal File System Detection and Parsing Engine
//!
//! This module provides the core functionality for detecting and managing
//! multiple file system formats across different platforms.

/// Supported file system types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsType {
    Unknown,
    Ntfs,
    Fat32,
    Exfat,
    Ext2,
    Ext3,
    Ext4,
    Btrfs,
    Xfs,
    Zfs,
    Apfs,
    HfsPlus,
    Refs,
    F2fs,
    Squashfs,
    Udf,
    Iso9660,
    Cramfs,
    Minix,
    Jfs,
    Reiserfs,
}

impl std::fmt::Display for FsType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsType::Unknown => write!(f, "Unknown"),
            FsType::Ntfs => write!(f, "NTFS"),
            FsType::Fat32 => write!(f, "FAT32"),
            FsType::Exfat => write!(f, "exFAT"),
            FsType::Ext2 => write!(f, "ext2"),
            FsType::Ext3 => write!(f, "ext3"),
            FsType::Ext4 => write!(f, "ext4"),
            FsType::Btrfs => write!(f, "Btrfs"),
            FsType::Xfs => write!(f, "XFS"),
            FsType::Zfs => write!(f, "ZFS"),
            FsType::Apfs => write!(f, "APFS"),
            FsType::HfsPlus => write!(f, "HFS+"),
            FsType::Refs => write!(f, "ReFS"),
            FsType::F2fs => write!(f, "F2FS"),
            FsType::Squashfs => write!(f, "SquashFS"),
            FsType::Udf => write!(f, "UDF"),
            FsType::Iso9660 => write!(f, "ISO9660"),
            FsType::Cramfs => write!(f, "CRAMFS"),
            FsType::Minix => write!(f, "Minix"),
            FsType::Jfs => write!(f, "JFS"),
            FsType::Reiserfs => write!(f, "ReiserFS"),
        }
    }
}

/// Detects the file system type from a byte slice (typically the first few KB of a device)
pub fn detect_filesystem(data: &[u8]) -> FsType {
    if data.len() < 512 {
        return FsType::Unknown;
    }

    // NTFS: "NTFS    " at offset 3
    if data.len() >= 11 && &data[3..11] == b"NTFS    " {
        return FsType::Ntfs;
    }

    // exFAT: "EXFAT   " at offset 3
    if data.len() >= 11 && &data[3..11] == b"EXFAT   " {
        return FsType::Exfat;
    }

    // FAT32: "FAT32   " at offset 82
    if data.len() >= 90 && &data[82..90] == b"FAT32   " {
        return FsType::Fat32;
    }

    // XFS: "XFSB" at offset 0
    if data.len() >= 4 && &data[0..4] == b"XFSB" {
        return FsType::Xfs;
    }

    // APFS: "NXSB" at offset 0
    if data.len() >= 4 && &data[0..4] == b"NXSB" {
        return FsType::Apfs;
    }

    // Btrfs: "_BHRfS_M" at offset 0x10040 (65600)
    if data.len() >= 0x10048 && &data[0x10040..0x10048] == b"_BHRfS_M" {
        return FsType::Btrfs;
    }

    // ext2/3/4: magic 0xEF53 at offset 0x438 (1080)
    if data.len() >= 0x468 {
        let magic = u16::from_le_bytes([data[0x438], data[0x439]]);
        if magic == 0xEF53 {
            let revision = u32::from_le_bytes([
                data[0x464], data[0x465], data[0x466], data[0x467],
            ]);
            if revision == 1 {
                let incompat = u32::from_le_bytes([
                    data[0x460], data[0x461], data[0x462], data[0x463],
                ]);
                let ro_compat = u32::from_le_bytes([
                    data[0x464], data[0x465], data[0x466], data[0x467],
                ]);
                if (incompat & 0x02D0) != 0 || (ro_compat & 0x0060) != 0 {
                    return FsType::Ext4;
                }
                let compat = u32::from_le_bytes([
                    data[0x45C], data[0x45D], data[0x45E], data[0x45F],
                ]);
                if (compat & 0x0004) != 0 {
                    return FsType::Ext3;
                }
            }
            return FsType::Ext2;
        }
    }

    // ZFS: 0x00BAB10C at offset 0x200 or 0x4000
    if data.len() >= 0x204 {
        let magic = u32::from_be_bytes([data[0x200], data[0x201], data[0x202], data[0x203]]);
        if magic == 0x00BAB10C {
            return FsType::Zfs;
        }
    }
    if data.len() >= 0x4004 {
        let magic = u32::from_be_bytes([data[0x4000], data[0x4001], data[0x4002], data[0x4003]]);
        if magic == 0x00BAB10C {
            return FsType::Zfs;
        }
    }

    // HFS+: "H+" or "HX" at offset 0x400
    if data.len() >= 0x402 {
        if &data[0x400..0x402] == b"H+" || &data[0x400..0x402] == b"HX" {
            return FsType::HfsPlus;
        }
    }

    // F2FS: 0xF2F52010 at offset 0x400 (1024)
    if data.len() >= 0x404 {
        let magic = u32::from_le_bytes([data[0x400], data[0x401], data[0x402], data[0x403]]);
        if magic == 0xF2F52010 {
            return FsType::F2fs;
        }
    }

    // SquashFS: "hsqs" (LE) or "sqsh" (BE) at offset 0
    if data.len() >= 4 {
        if &data[0..4] == b"hsqs" || &data[0..4] == b"sqsh" {
            return FsType::Squashfs;
        }
    }

    // ISO9660: "CD001" at offset 0x8001
    if data.len() >= 0x8006 {
        if &data[0x8001..0x8006] == b"CD001" {
            return FsType::Iso9660;
        }
    }

    // JFS: "JFS1" at offset 0x8000
    if data.len() >= 0x8004 {
        if &data[0x8000..0x8004] == b"JFS1" {
            return FsType::Jfs;
        }
    }

    // ReiserFS: "ReIsErFs" at offset 0x8200
    if data.len() >= 0x8208 {
        if &data[0x8200..0x8208] == b"ReIsErFs" {
            return FsType::Reiserfs;
        }
    }

    // CRAMFS: 0x28CD3D45 at offset 0
    if data.len() >= 4 {
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic == 0x28CD3D45 {
            return FsType::Cramfs;
        }
    }

    // Minix: various magic numbers at offset 0
    if data.len() >= 2 {
        let magic = u16::from_le_bytes([data[0], data[1]]);
        if magic == 0x137F || magic == 0x138F || magic == 0x2468 || magic == 0x2478 {
            return FsType::Minix;
        }
    }

    FsType::Unknown
}

// ============= NTFS PARSER =============

/// Parse NTFS boot sector to find MFT location
pub fn parse_ntfs_boot_sector(data: &[u8]) -> Result<(u64, u32), &'static str> {
    if data.len() < 512 {
        return Err("Data too small for NTFS boot sector");
    }

    // Check NTFS signature
    if &data[3..11] != b"NTFS    " {
        return Err("Not an NTFS volume");
    }

    // Bytes per sector (offset 11, 2 bytes, little-endian)
    let bytes_per_sector = u16::from_le_bytes([data[11], data[12]]) as u64;

    // Sectors per cluster (offset 13, 1 byte)
    let sectors_per_cluster = data[13] as u64;

    // MFT cluster number (offset 48, 8 bytes, little-endian)
    let mft_cluster = u64::from_le_bytes([
        data[48], data[49], data[50], data[51],
        data[52], data[53], data[54], data[55],
    ]);

    // Calculate MFT offset in bytes
    let mft_offset = mft_cluster * sectors_per_cluster * bytes_per_sector;

    Ok((mft_offset, bytes_per_sector as u32))
}

/// Read a single MFT entry
pub fn read_mft_entry(data: &[u8], offset: usize) -> Option<u16> {
    if offset + 1024 > data.len() {
        return None;
    }

    let entry_data = &data[offset..offset + 1024];

    // Check signature "FILE"
    if &entry_data[0..4] != b"FILE" {
        return None;
    }

    let flags = u16::from_le_bytes([entry_data[22], entry_data[23]]);

    Some(flags)
}

/// Extract file name from MFT entry (prioritizes long names over short 8.3 names)
pub fn extract_filename_from_mft(entry_data: &[u8]) -> Option<String> {
    if entry_data.len() < 1024 {
        return None;
    }

    let mut offset = 56; // Start after MFT header
    let mut best_name: Option<String> = None;
    let mut best_name_type = 0xFF; // Lower is better (0=POSIX, 1=Win32, 2=DOS, 3=Win32+DOS)

    while offset + 16 < entry_data.len() {
        let attr_type = u32::from_le_bytes([
            entry_data[offset],
            entry_data[offset + 1],
            entry_data[offset + 2],
            entry_data[offset + 3],
        ]);

        // End of attributes marker
        if attr_type == 0xFFFFFFFF {
            break;
        }

        let attr_length = u32::from_le_bytes([
            entry_data[offset + 4],
            entry_data[offset + 5],
            entry_data[offset + 6],
            entry_data[offset + 7],
        ]) as usize;

        if attr_length == 0 || offset + attr_length > entry_data.len() {
            break;
        }

        // FileName attribute (type 0x30)
        if attr_type == 0x30 {
            let non_resident = entry_data[offset + 8];

            if non_resident == 0 {
                // Resident attribute
                let content_offset = u16::from_le_bytes([
                    entry_data[offset + 20],
                    entry_data[offset + 21],
                ]) as usize;

                let content_size = u32::from_le_bytes([
                    entry_data[offset + 16],
                    entry_data[offset + 17],
                    entry_data[offset + 18],
                    entry_data[offset + 19],
                ]) as usize;

                if offset + content_offset + content_size <= entry_data.len() {
                    let filename_data = &entry_data[offset + content_offset..offset + content_offset + content_size];

                    if filename_data.len() >= 66 {
                        // Name Type is at offset 65 (after parent ref, flags, name length)
                        let name_type = filename_data[65];
                        let name_length = filename_data[64] as usize;
                        let name_start = 66;

                        if name_start + name_length * 2 <= filename_data.len() && name_length > 0 {
                            let name_bytes = &filename_data[name_start..name_start + name_length * 2];

                            // Convert UTF-16LE to String
                            let utf16_chars: Vec<u16> = name_bytes
                                .chunks_exact(2)
                                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                                .collect();

                            if let Ok(name) = String::from_utf16(&utf16_chars) {
                                // Prioritize: Win32 (1) or POSIX (0) over DOS (2)
                                // If current name is better, use it
                                if name_type < best_name_type {
                                    best_name = Some(name);
                                    best_name_type = name_type;
                                    
                                    // If we found Win32 or POSIX, no need to look further
                                    if name_type == 0 || name_type == 1 {
                                        return best_name;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        offset += attr_length;
    }

    best_name
}


/// Extract file metadata (size, timestamps) from MFT entry
pub fn extract_file_metadata(entry_data: &[u8]) -> Option<(u64, u64, u64)> {
    if entry_data.len() < 1024 {
        return None;
    }

    let mut offset = 56;

    while offset + 16 < entry_data.len() {
        let attr_type = u32::from_le_bytes([
            entry_data[offset],
            entry_data[offset + 1],
            entry_data[offset + 2],
            entry_data[offset + 3],
        ]);

        if attr_type == 0xFFFFFFFF {
            break;
        }

        let attr_length = u32::from_le_bytes([
            entry_data[offset + 4],
            entry_data[offset + 5],
            entry_data[offset + 6],
            entry_data[offset + 7],
        ]) as usize;

        if attr_length == 0 || offset + attr_length > entry_data.len() {
            break;
        }

        // Standard Information attribute (type 0x10)
        if attr_type == 0x10 {
            let non_resident = entry_data[offset + 8];

            if non_resident == 0 {
                let content_offset = u16::from_le_bytes([
                    entry_data[offset + 20],
                    entry_data[offset + 21],
                ]) as usize;

                if offset + content_offset + 48 <= entry_data.len() {
                    let timestamps = &entry_data[offset + content_offset..offset + content_offset + 48];

                    // Created, Modified, MFT Modified, Accessed (each 8 bytes, Windows FILETIME)
                    let created = u64::from_le_bytes([
                        timestamps[0], timestamps[1], timestamps[2], timestamps[3],
                        timestamps[4], timestamps[5], timestamps[6], timestamps[7],
                    ]);
                    let modified = u64::from_le_bytes([
                        timestamps[8], timestamps[9], timestamps[10], timestamps[11],
                        timestamps[12], timestamps[13], timestamps[14], timestamps[15],
                    ]);
                    let accessed = u64::from_le_bytes([
                        timestamps[32], timestamps[33], timestamps[34], timestamps[35],
                        timestamps[36], timestamps[37], timestamps[38], timestamps[39],
                    ]);

                    return Some((created, modified, accessed));
                }
            }
        }

        // Data attribute (type 0x80) - for file size
        if attr_type == 0x80 {
            let non_resident = entry_data[offset + 8];

            if non_resident == 0 {
                // Resident: actual size at offset 16
                let actual_size = u32::from_le_bytes([
                    entry_data[offset + 16],
                    entry_data[offset + 17],
                    entry_data[offset + 18],
                    entry_data[offset + 19],
                ]) as u64;
                return Some((0, 0, actual_size));
            } else {
                // Non-resident: actual size at offset 48
                if offset + 56 <= entry_data.len() {
                    let actual_size = u64::from_le_bytes([
                        entry_data[offset + 48],
                        entry_data[offset + 49],
                        entry_data[offset + 50],
                        entry_data[offset + 51],
                        entry_data[offset + 52],
                        entry_data[offset + 53],
                        entry_data[offset + 54],
                        entry_data[offset + 55],
                    ]);
                    return Some((0, 0, actual_size));
                }
            }
        }

        offset += attr_length;
    }

    None
}

/// Convert Windows FILETIME to Unix timestamp
pub fn filetime_to_unix(filetime: u64) -> u64 {
    if filetime == 0 {
        return 0;
    }
    // Windows FILETIME is 100-nanosecond intervals since January 1, 1601
    // Unix timestamp is seconds since January 1, 1970
    // Difference is 11644473600 seconds
    (filetime / 10_000_000).saturating_sub(11_644_473_600)
}

/// Format file size in human-readable format
pub fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}


/// Check if MFT entry is a directory
pub fn is_directory(flags: u16) -> bool {
    (flags & 0x02) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntfs_detection() {
        let mut data = vec![0u8; 512];
        data[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(detect_filesystem(&data), FsType::Ntfs);
    }

    #[test]
    fn test_exfat_detection() {
        let mut data = vec![0u8; 512];
        data[3..11].copy_from_slice(b"EXFAT   ");
        assert_eq!(detect_filesystem(&data), FsType::Exfat);
    }

    #[test]
    fn test_fat32_detection() {
        let mut data = vec![0u8; 512];
        data[82..90].copy_from_slice(b"FAT32   ");
        assert_eq!(detect_filesystem(&data), FsType::Fat32);
    }

    #[test]
    fn test_xfs_detection() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"XFSB");
        assert_eq!(detect_filesystem(&data), FsType::Xfs);
    }

    #[test]
    fn test_btrfs_detection() {
        let mut data = vec![0u8; 0x10050];
        data[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        assert_eq!(detect_filesystem(&data), FsType::Btrfs);
    }

    #[test]
    fn test_ext4_detection() {
        let mut data = vec![0u8; 2048];
        data[0x438] = 0x53;
        data[0x439] = 0xEF;
        data[0x464] = 0x01;
        data[0x460] = 0xD0;
        data[0x461] = 0x02;
        assert_eq!(detect_filesystem(&data), FsType::Ext4);
    }

    #[test]
    fn test_unknown() {
        let data = vec![0u8; 512];
        assert_eq!(detect_filesystem(&data), FsType::Unknown);
    }

    #[test]
    fn test_display() {
        assert_eq!(format!("{}", FsType::Ntfs), "NTFS");
        assert_eq!(format!("{}", FsType::Btrfs), "Btrfs");
        assert_eq!(format!("{}", FsType::Ext4), "ext4");
    }
}