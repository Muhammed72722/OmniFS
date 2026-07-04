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

// ============= EXT4 PARSER =============

/// ext4 Superblock structure
#[derive(Debug, Clone)]
pub struct Ext4Superblock {
    pub total_blocks: u64,
    pub total_inodes: u32,
    pub block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub first_data_block: u32,
    pub inode_size: u16,
    pub inode_table_start: u64,
    pub journal_inode: u32,
    pub volume_name: String,
}

/// ext4 Block Group Descriptor
#[derive(Debug, Clone)]
pub struct Ext4BlockGroupDescriptor {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks: u16,
    pub free_inodes: u16,
    pub used_dirs: u16,
}

/// ext4 Inode structure
#[derive(Debug, Clone)]
pub struct Ext4Inode {
    pub mode: u16,
    pub uid: u16,
    pub gid: u16,
    pub size: u64,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    pub links: u16,
    pub blocks: u64,
    pub flags: u32,
    pub osd2: u32,
    pub block_pointers: [u32; 15], // 12 direct + 1 indirect + 1 double + 1 triple
    pub generation: u32,
    pub file_acl: u32,
    pub dir_acl: u32,
    pub fragment_address: u32,
}

/// ext4 Directory Entry
#[derive(Debug, Clone)]
pub struct Ext4DirEntry {
    pub inode: u32,
    pub name_len: u8,
    pub file_type: u8,
    pub name: String,
}

impl Ext4Inode {
    pub fn is_dir(&self) -> bool {
        (self.mode & 0xF000) == 0x4000
    }
    
    pub fn is_file(&self) -> bool {
        (self.mode & 0xF000) == 0x8000
    }
    
    pub fn is_symlink(&self) -> bool {
        (self.mode & 0xF000) == 0xA000
    }
}

/// Parse ext4 superblock
pub fn parse_ext4_superblock(data: &[u8]) -> Result<Ext4Superblock, &'static str> {
    if data.len() < 0x468 {
        return Err("Data too small for ext4 superblock");
    }
    
    // Verify magic number
    let magic = u16::from_le_bytes([data[0x438], data[0x439]]);
    if magic != 0xEF53 {
        return Err("Not an ext filesystem");
    }
    
    // Total blocks (offset 0x20, 4 bytes)
    let total_blocks_lo = u32::from_le_bytes([data[0x20], data[0x21], data[0x22], data[0x23]]);
    let total_blocks_hi = u32::from_le_bytes([data[0x150], data[0x151], data[0x152], data[0x153]]);
    let total_blocks = ((total_blocks_hi as u64) << 32) | (total_blocks_lo as u64);
    
    // Total inodes (offset 0x28, 4 bytes)
    let total_inodes = u32::from_le_bytes([data[0x28], data[0x29], data[0x2A], data[0x2B]]);
    
    // Block size (offset 0x18, 4 bytes, encoded as 2^N where N can be negative)
    let block_size_val = i32::from_le_bytes([data[0x18], data[0x19], data[0x1A], data[0x1B]]);
    let block_size = if block_size_val >= 0 {
        1024u32 << block_size_val
    } else {
        1024u32 >> (-block_size_val)
    };
    
    // Blocks per group (offset 0x20, 4 bytes)
    let blocks_per_group = u32::from_le_bytes([data[0x20], data[0x21], data[0x22], data[0x23]]);
    
    // Inodes per group (offset 0x28, 4 bytes)
    let inodes_per_group = u32::from_le_bytes([data[0x28], data[0x29], data[0x2A], data[0x2B]]);
    
    // First data block (offset 0x14, 4 bytes)
    let first_data_block = u32::from_le_bytes([data[0x14], data[0x15], data[0x16], data[0x17]]);
    
    // Inode size (offset 0x58, 2 bytes)
    let inode_size = u16::from_le_bytes([data[0x58], data[0x59]]);
    
    // Volume name (offset 0x78, 16 bytes, null-terminated string)
    let vol_name_end = data[0x78..0x88].iter().position(|&b| b == 0).unwrap_or(16);
    let volume_name = String::from_utf8_lossy(&data[0x78..0x78 + vol_name_end]).to_string();
    
    Ok(Ext4Superblock {
        total_blocks,
        total_inodes,
        block_size,
        blocks_per_group,
        inodes_per_group,
        first_data_block,
        inode_size,
        inode_table_start: 0, // Calculated from block group descriptors
        journal_inode: 0,
        volume_name,
    })
}

/// Parse block group descriptors
pub fn parse_ext4_block_group_descriptors(
    superblock: &Ext4Superblock,
    data: &[u8],
) -> Vec<Ext4BlockGroupDescriptor> {
    let mut descriptors = Vec::new();
    
    // Block group descriptors start after superblock (at block 2 for 1K blocks, or block 1 for larger)
    let desc_start = if superblock.block_size <= 1024 {
        2 * 1024
    } else {
        superblock.block_size as usize
    };
    
    // Each descriptor is 64 bytes in ext4
    let desc_size = 64;
    let num_groups = ((superblock.total_blocks + superblock.blocks_per_group as u64 - 1) 
        / superblock.blocks_per_group as u64) as usize;
    
    for i in 0..num_groups {
        let offset = desc_start + i * desc_size;
        if offset + desc_size > data.len() {
            break;
        }
        
        let desc_data = &data[offset..offset + desc_size];
        
        let block_bitmap = u64::from_le_bytes([
            desc_data[0], desc_data[1], desc_data[2], desc_data[3],
            desc_data[4], desc_data[5], desc_data[6], desc_data[7],
        ]);
        
        let inode_bitmap = u64::from_le_bytes([
            desc_data[8], desc_data[9], desc_data[10], desc_data[11],
            desc_data[12], desc_data[13], desc_data[14], desc_data[15],
        ]);
        
        let inode_table = u64::from_le_bytes([
            desc_data[16], desc_data[17], desc_data[18], desc_data[19],
            desc_data[20], desc_data[21], desc_data[22], desc_data[23],
        ]);
        
        let free_blocks = u16::from_le_bytes([desc_data[24], desc_data[25]]);
        let free_inodes = u16::from_le_bytes([desc_data[26], desc_data[27]]);
        let used_dirs = u16::from_le_bytes([desc_data[28], desc_data[29]]);
        
        descriptors.push(Ext4BlockGroupDescriptor {
            block_bitmap,
            inode_bitmap,
            inode_table,
            free_blocks,
            free_inodes,
            used_dirs,
        });
    }
    
    descriptors
}

/// Read an ext4 inode
pub fn read_ext4_inode(data: &[u8], inode_num: u32, superblock: &Ext4Superblock, descriptors: &[Ext4BlockGroupDescriptor]) -> Option<Ext4Inode> {
    if inode_num == 0 || descriptors.is_empty() {
        return None;
    }
    
    let inodes_per_group = superblock.inodes_per_group;
    let group_index = ((inode_num - 1) / inodes_per_group) as usize;
    let index_in_group = ((inode_num - 1) % inodes_per_group) as usize;
    
    if group_index >= descriptors.len() {
        return None;
    }
    
    let group_desc = &descriptors[group_index];
    let inode_table_block = group_desc.inode_table;
    let inode_size = superblock.inode_size as usize;
    let block_size = superblock.block_size as usize;
    
    // Calculate inode offset
    let inode_offset = (inode_table_block * block_size as u64 + (index_in_group * inode_size) as u64) as usize;
    
    if inode_offset + inode_size > data.len() {
        return None;
    }
    
    let inode_data = &data[inode_offset..inode_offset + inode_size];
    
    let mode = u16::from_le_bytes([inode_data[0], inode_data[1]]);
    let uid = u16::from_le_bytes([inode_data[2], inode_data[3]]);
    let gid = u16::from_le_bytes([inode_data[4], inode_data[5]]);
    let size_lo = u32::from_le_bytes([inode_data[8], inode_data[9], inode_data[10], inode_data[11]]);
    let size_hi = u32::from_le_bytes([inode_data[0x14], inode_data[0x15], inode_data[0x16], inode_data[0x17]]);
    let size = ((size_hi as u64) << 32) | (size_lo as u64);
    
    let atime = u32::from_le_bytes([inode_data[12], inode_data[13], inode_data[14], inode_data[15]]);
    let mtime = u32::from_le_bytes([inode_data[16], inode_data[17], inode_data[18], inode_data[19]]);
    let ctime = u32::from_le_bytes([inode_data[20], inode_data[21], inode_data[22], inode_data[23]]);
    
    let links = u16::from_le_bytes([inode_data[6], inode_data[7]]);
    let blocks_lo = u32::from_le_bytes([inode_data[28], inode_data[29], inode_data[30], inode_data[31]]);
    let blocks_hi = u32::from_le_bytes([inode_data[0x1C], inode_data[0x1D], inode_data[0x1E], inode_data[0x1F]]);
    let blocks = ((blocks_hi as u64) << 32) | (blocks_lo as u64);
    
    let flags = u32::from_le_bytes([inode_data[0x20], inode_data[0x21], inode_data[0x22], inode_data[0x23]]);
    let osd2 = u32::from_le_bytes([inode_data[0x24], inode_data[0x25], inode_data[0x26], inode_data[0x27]]);
    
    // Block pointers (12 direct + 1 indirect + 1 double indirect + 1 triple indirect)
    let mut block_pointers = [0u32; 15];
    for i in 0..15 {
        block_pointers[i] = u32::from_le_bytes([
            inode_data[0x28 + i * 4],
            inode_data[0x29 + i * 4],
            inode_data[0x2A + i * 4],
            inode_data[0x2B + i * 4],
        ]);
    }
    
    let generation = u32::from_le_bytes([inode_data[0x64], inode_data[0x65], inode_data[0x66], inode_data[0x67]]);
    let file_acl = u32::from_le_bytes([inode_data[0x68], inode_data[0x69], inode_data[0x6A], inode_data[0x6B]]);
    let dir_acl = u32::from_le_bytes([inode_data[0x6C], inode_data[0x6D], inode_data[0x6E], inode_data[0x6F]]);
    let fragment_address = u32::from_le_bytes([inode_data[0x70], inode_data[0x71], inode_data[0x72], inode_data[0x73]]);
    
    Some(Ext4Inode {
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
        ctime,
        links,
        blocks,
        flags,
        osd2,
        block_pointers,
        generation,
        file_acl,
        dir_acl,
        fragment_address,
    })
}

/// Read directory entries from an ext4 directory inode
pub fn read_ext4_directory(data: &[u8], inode: &Ext4Inode, superblock: &Ext4Superblock, descriptors: &[Ext4BlockGroupDescriptor]) -> Vec<Ext4DirEntry> {
    let mut entries = Vec::new();
    let block_size = superblock.block_size as usize;
    
    // For simplicity, read from the first direct block pointer
    // In a full implementation, you'd need to handle indirect blocks and extents
    for &block_ptr in &inode.block_pointers[0..12] {
        if block_ptr == 0 {
            continue;
        }
        
        let block_offset = (block_ptr as usize) * block_size;
        if block_offset >= data.len() {
            continue;
        }
        
        let mut offset = 0;
        while offset + 8 < block_size && block_offset + offset < data.len() {
            let block_data = &data[block_offset + offset..];
            
            let inode_num = u32::from_le_bytes([block_data[0], block_data[1], block_data[2], block_data[3]]);
            let rec_len = u16::from_le_bytes([block_data[4], block_data[5]]) as usize;
            let name_len = block_data[6];
            let file_type = block_data[7];
            
            if rec_len == 0 || offset + rec_len > block_size {
                break;
            }
            
            if inode_num != 0 && name_len > 0 && name_len <= 255 {
                let name_bytes = &block_data[8..8 + name_len as usize];
                if let Ok(name) = std::str::from_utf8(name_bytes) {
                    if name != "." && name != ".." {
                        entries.push(Ext4DirEntry {
                            inode: inode_num,
                            name_len,
                            file_type,
                            name: name.to_string(),
                        });
                    }
                }
            }
            
            offset += rec_len;
        }
    }
    
    entries
}

/// Get file type from ext4 directory entry type
pub fn ext4_file_type_name(file_type: u8) -> &'static str {
    match file_type {
        1 => "File",
        2 => "Directory",
        3 => "Character Device",
        4 => "Block Device",
        5 => "FIFO",
        6 => "Socket",
        7 => "Symlink",
        _ => "Unknown",
    }
}

// ============= BTRFS PARSER =============

/// Btrfs Superblock structure
#[derive(Debug, Clone)]
pub struct BtrfsSuperblock {
    pub total_bytes: u64,
    pub num_devices: u64,
    pub sector_size: u32,
    pub node_size: u32,
    pub leaf_size: u32,
    pub stripe_size: u32,
    pub root_dir_objectid: u64,
    pub chunk_root_generation: u64,
    pub root_generation: u64,
    pub filesystem_id: u64,
    pub label: String,
}

/// Parse Btrfs superblock
pub fn parse_btrfs_superblock(data: &[u8]) -> Result<BtrfsSuperblock, &'static str> {
    if data.len() < 0x10048 {
        return Err("Data too small for Btrfs superblock");
    }
    
    // Verify magic number
    if &data[0x10040..0x10048] != b"_BHRfS_M" {
        return Err("Not a Btrfs filesystem");
    }
    
    let total_bytes = u64::from_le_bytes([
        data[0x10048], data[0x10049], data[0x1004A], data[0x1004B],
        data[0x1004C], data[0x1004D], data[0x1004E], data[0x1004F],
    ]);
    
    let num_devices = u64::from_le_bytes([
        data[0x10068], data[0x10069], data[0x1006A], data[0x1006B],
        data[0x1006C], data[0x1006D], data[0x1006E], data[0x1006F],
    ]);
    
    let sector_size = u32::from_le_bytes([
        data[0x10080], data[0x10081], data[0x10082], data[0x10083],
    ]);
    
    let node_size = u32::from_le_bytes([
        data[0x10084], data[0x10085], data[0x10086], data[0x10087],
    ]);
    
    let leaf_size = u32::from_le_bytes([
        data[0x10088], data[0x10089], data[0x1008A], data[0x1008B],
    ]);
    
    let stripe_size = u32::from_le_bytes([
        data[0x1008C], data[0x1008D], data[0x1008E], data[0x1008F],
    ]);
    
    let root_dir_objectid = u64::from_le_bytes([
        data[0x100A0], data[0x100A1], data[0x100A2], data[0x100A3],
        data[0x100A4], data[0x100A5], data[0x100A6], data[0x100A7],
    ]);
    
    let chunk_root_generation = u64::from_le_bytes([
        data[0x100A8], data[0x100A9], data[0x100AA], data[0x100AB],
        data[0x100AC], data[0x100AD], data[0x100AE], data[0x100AF],
    ]);
    
    let root_generation = u64::from_le_bytes([
        data[0x100B0], data[0x100B1], data[0x100B2], data[0x100B3],
        data[0x100B4], data[0x100B5], data[0x100B6], data[0x100B7],
    ]);
    
    let filesystem_id = u64::from_le_bytes([
        data[0x100B8], data[0x100B9], data[0x100BA], data[0x100BB],
        data[0x100BC], data[0x100BD], data[0x100BE], data[0x100BF],
    ]);
    
    let label_end = data[0x10133..0x10233].iter().position(|&b| b == 0).unwrap_or(256);
    let label = String::from_utf8_lossy(&data[0x10133..0x10133 + label_end]).to_string();
    
    Ok(BtrfsSuperblock {
        total_bytes,
        num_devices,
        sector_size,
        node_size,
        leaf_size,
        stripe_size,
        root_dir_objectid,
        chunk_root_generation,
        root_generation,
        filesystem_id,
        label,
    })
}

// ============= XFS PARSER =============

/// XFS Superblock structure
#[derive(Debug, Clone)]
pub struct XfsSuperblock {
    pub block_count: u64,
    pub rblock_count: u64,
    pub dblocks: u64,
    pub rblocks: u64,
    pub rextents: u64,
    pub inode_count: u64,
    pub icount: u64,
    pub imax_pct: u32,
    pub block_size: u32,
    pub sect_size: u32,
    pub uuid: [u8; 16],
    pub label: String,
}

/// Parse XFS superblock
pub fn parse_xfs_superblock(data: &[u8]) -> Result<XfsSuperblock, &'static str> {
    if data.len() < 512 {
        return Err("Data too small for XFS superblock");
    }
    
    // Verify magic number "XFSB"
    if &data[0..4] != b"XFSB" {
        return Err("Not an XFS filesystem");
    }
    
    // Block size (offset 16, 4 bytes, big-endian)
    let block_size = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    
    // Sector size (offset 20, 4 bytes, big-endian)
    let sect_size = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    
    // Block count (offset 24, 8 bytes, big-endian)
    let block_count = u64::from_be_bytes([
        data[24], data[25], data[26], data[27],
        data[28], data[29], data[30], data[31],
    ]);
    
    // Rblock count (offset 32, 8 bytes, big-endian)
    let rblock_count = u64::from_be_bytes([
        data[32], data[33], data[34], data[35],
        data[36], data[37], data[38], data[39],
    ]);
    
    // Dblocks (offset 40, 8 bytes, big-endian)
    let dblocks = u64::from_be_bytes([
        data[40], data[41], data[42], data[43],
        data[44], data[45], data[46], data[47],
    ]);
    
    // Rblocks (offset 48, 8 bytes, big-endian)
    let rblocks = u64::from_be_bytes([
        data[48], data[49], data[50], data[51],
        data[52], data[53], data[54], data[55],
    ]);
    
    // Rextents (offset 56, 8 bytes, big-endian)
    let rextents = u64::from_be_bytes([
        data[56], data[57], data[58], data[59],
        data[60], data[61], data[62], data[63],
    ]);
    
    // Inode count (offset 104, 8 bytes, big-endian)
    let inode_count = u64::from_be_bytes([
        data[104], data[105], data[106], data[107],
        data[108], data[109], data[110], data[111],
    ]);
    
    // Icount (offset 112, 8 bytes, big-endian)
    let icount = u64::from_be_bytes([
        data[112], data[113], data[114], data[115],
        data[116], data[117], data[118], data[119],
    ]);
    
    // Imax_pct (offset 120, 4 bytes, big-endian)
    let imax_pct = u32::from_be_bytes([data[120], data[121], data[122], data[123]]);
    
    // UUID (offset 124, 16 bytes)
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&data[124..140]);
    
    // Label (offset 140, 12 bytes, null-terminated)
    let label_end = data[140..152].iter().position(|&b| b == 0).unwrap_or(12);
    let label = String::from_utf8_lossy(&data[140..140 + label_end]).to_string();
    
    Ok(XfsSuperblock {
        block_count,
        rblock_count,
        dblocks,
        rblocks,
        rextents,
        inode_count,
        icount,
        imax_pct,
        block_size,
        sect_size,
        uuid,
        label,
    })
}

// ============= APFS PARSER =============

/// APFS Container Superblock structure
#[derive(Debug, Clone)]
pub struct ApfsSuperblock {
    pub magic: u64,
    pub checksum: u32,
    pub next_oid: u64,
    pub next_xid: u64,
    pub xp_desc_blocks: u64,
    pub xp_main_extent_off: u64,
    pub xp_main_extent_len: u64,
    pub xp_efi_json_len: u64,
    pub block_size: u32,
    pub obj_type: u32,
    pub fs_count: u32,
    pub feature_flags: u64,
    pub compatible_flags: u64,
    pub incompatible_flags: u64,
    pub unmount_time: u64,
    pub reserved: [u8; 368],
}

/// Parse APFS container superblock (NXSB)
pub fn parse_apfs_superblock(data: &[u8]) -> Result<ApfsSuperblock, &'static str> {
    if data.len() < 4096 {
        return Err("Data too small for APFS superblock");
    }
    
    // Verify magic number "NXSB"
    if &data[0..4] != b"NXSB" {
        return Err("Not an APFS container");
    }
    
    let magic = u64::from_le_bytes([
        data[0], data[1], data[2], data[3],
        data[4], data[5], data[6], data[7],
    ]);
    
    let checksum = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    
    let next_oid = u64::from_le_bytes([
        data[16], data[17], data[18], data[19],
        data[20], data[21], data[22], data[23],
    ]);
    
    let next_xid = u64::from_le_bytes([
        data[24], data[25], data[26], data[27],
        data[28], data[29], data[30], data[31],
    ]);
    
    let xp_desc_blocks = u64::from_le_bytes([
        data[32], data[33], data[34], data[35],
        data[36], data[37], data[38], data[39],
    ]);
    
    let xp_main_extent_off = u64::from_le_bytes([
        data[40], data[41], data[42], data[43],
        data[44], data[45], data[46], data[47],
    ]);
    
    let xp_main_extent_len = u64::from_le_bytes([
        data[48], data[49], data[50], data[51],
        data[52], data[53], data[54], data[55],
    ]);
    
    let xp_efi_json_len = u64::from_le_bytes([
        data[56], data[57], data[58], data[59],
        data[60], data[61], data[62], data[63],
    ]);
    
    let block_size = u32::from_le_bytes([data[64], data[65], data[66], data[67]]);
    let obj_type = u32::from_le_bytes([data[68], data[69], data[70], data[71]]);
    
    let fs_count = u32::from_le_bytes([data[72], data[73], data[74], data[75]]);
    
    let feature_flags = u64::from_le_bytes([
        data[80], data[81], data[82], data[83],
        data[84], data[85], data[86], data[87],
    ]);
    
    let compatible_flags = u64::from_le_bytes([
        data[88], data[89], data[90], data[91],
        data[92], data[93], data[94], data[95],
    ]);
    
    let incompatible_flags = u64::from_le_bytes([
        data[96], data[97], data[98], data[99],
        data[100], data[101], data[102], data[103],
    ]);
    
    let unmount_time = u64::from_le_bytes([
        data[104], data[105], data[106], data[107],
        data[108], data[109], data[110], data[111],
    ]);
    
    let mut reserved = [0u8; 368];
    reserved.copy_from_slice(&data[112..480]);
    
    Ok(ApfsSuperblock {
        magic,
        checksum,
        next_oid,
        next_xid,
        xp_desc_blocks,
        xp_main_extent_off,
        xp_main_extent_len,
        xp_efi_json_len,
        block_size,
        obj_type,
        fs_count,
        feature_flags,
        compatible_flags,
        incompatible_flags,
        unmount_time,
        reserved,
    })
}

// ============= HFS+ PARSER =============

/// HFS+ Volume Header structure
#[derive(Debug, Clone)]
pub struct HfsPlusVolumeHeader {
    pub signature: u16,
    pub version: u16,
    pub attributes: u32,
    pub last_mounted_version: u32,
    pub journal_info_block: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub backup_date: u32,
    pub checked_date: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub next_allocation: u32,
    pub rsrc_clump_size: u32,
    pub data_clump_size: u32,
    pub next_cnid: u32,
    pub write_count: u32,
    pub encodings_bmp: u64,
    pub finder_info: [u8; 32],
    pub volume_name: String,
}

/// Parse HFS+ volume header
pub fn parse_hfsplus_volume_header(data: &[u8]) -> Result<HfsPlusVolumeHeader, &'static str> {
    if data.len() < 1024 {
        return Err("Data too small for HFS+ volume header");
    }
    
    // Volume header starts at offset 0x400 (1024)
    let vh_offset = 0x400;
    let vh_data = &data[vh_offset..vh_offset + 512];
    
    // Verify signature "H+" or "HX"
    let signature = u16::from_be_bytes([vh_data[0], vh_data[1]]);
    if signature != 0x482B && signature != 0x4858 {
        return Err("Not an HFS+ filesystem");
    }
    
    let version = u16::from_be_bytes([vh_data[2], vh_data[3]]);
    let attributes = u32::from_be_bytes([vh_data[4], vh_data[5], vh_data[6], vh_data[7]]);
    let last_mounted_version = u32::from_be_bytes([vh_data[8], vh_data[9], vh_data[10], vh_data[11]]);
    let journal_info_block = u32::from_be_bytes([vh_data[12], vh_data[13], vh_data[14], vh_data[15]]);
    
    let create_date = u32::from_be_bytes([vh_data[16], vh_data[17], vh_data[18], vh_data[19]]);
    let modify_date = u32::from_be_bytes([vh_data[20], vh_data[21], vh_data[22], vh_data[23]]);
    let backup_date = u32::from_be_bytes([vh_data[24], vh_data[25], vh_data[26], vh_data[27]]);
    let checked_date = u32::from_be_bytes([vh_data[28], vh_data[29], vh_data[30], vh_data[31]]);
    
    let file_count = u32::from_be_bytes([vh_data[32], vh_data[33], vh_data[34], vh_data[35]]);
    let folder_count = u32::from_be_bytes([vh_data[36], vh_data[37], vh_data[38], vh_data[39]]);
    
    let block_size = u32::from_be_bytes([vh_data[40], vh_data[41], vh_data[42], vh_data[43]]);
    let total_blocks = u32::from_be_bytes([vh_data[44], vh_data[45], vh_data[46], vh_data[47]]);
    let free_blocks = u32::from_be_bytes([vh_data[48], vh_data[49], vh_data[50], vh_data[51]]);
    let next_allocation = u32::from_be_bytes([vh_data[52], vh_data[53], vh_data[54], vh_data[55]]);
    
    let rsrc_clump_size = u32::from_be_bytes([vh_data[56], vh_data[57], vh_data[58], vh_data[59]]);
    let data_clump_size = u32::from_be_bytes([vh_data[60], vh_data[61], vh_data[62], vh_data[63]]);
    let next_cnid = u32::from_be_bytes([vh_data[64], vh_data[65], vh_data[66], vh_data[67]]);
    let write_count = u32::from_be_bytes([vh_data[68], vh_data[69], vh_data[70], vh_data[71]]);
    
    let encodings_bmp = u64::from_be_bytes([
        vh_data[72], vh_data[73], vh_data[74], vh_data[75],
        vh_data[76], vh_data[77], vh_data[78], vh_data[79],
    ]);
    
    let mut finder_info = [0u8; 32];
    finder_info.copy_from_slice(&vh_data[80..112]);
    
    // Volume name is UTF-16 BE, max 255 chars at offset 112, 256 bytes
    let name_len = vh_data[112] as usize;
    if name_len > 0 && name_len <= 255 {
        let name_bytes = &vh_data[114..114 + name_len * 2];
        let utf16_chars: Vec<u16> = name_bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect();
        let volume_name = String::from_utf16(&utf16_chars).unwrap_or_default();
        
        Ok(HfsPlusVolumeHeader {
            signature,
            version,
            attributes,
            last_mounted_version,
            journal_info_block,
            create_date,
            modify_date,
            backup_date,
            checked_date,
            file_count,
            folder_count,
            block_size,
            total_blocks,
            free_blocks,
            next_allocation,
            rsrc_clump_size,
            data_clump_size,
            next_cnid,
            write_count,
            encodings_bmp,
            finder_info,
            volume_name,
        })
    } else {
        Ok(HfsPlusVolumeHeader {
            signature,
            version,
            attributes,
            last_mounted_version,
            journal_info_block,
            create_date,
            modify_date,
            backup_date,
            checked_date,
            file_count,
            folder_count,
            block_size,
            total_blocks,
            free_blocks,
            next_allocation,
            rsrc_clump_size,
            data_clump_size,
            next_cnid,
            write_count,
            encodings_bmp,
            finder_info,
            volume_name: String::new(),
        })
    }
}

// ============= F2FS PARSER =============

/// F2FS Superblock structure
#[derive(Debug, Clone)]
pub struct F2fsSuperblock {
    pub magic: u32,
    pub major_ver: u16,
    pub minor_ver: u16,
    pub log_sectorsize: u32,
    pub log_sectors_per_block: u32,
    pub log_blocksize: u32,
    pub log_blocks_per_seg: u32,
    pub segs_per_sec: u32,
    pub secs_per_zone: u32,
    pub checksum_offset: u32,
    pub block_count: u64,
    pub section_count: u32,
    pub segment_count_ckpt: u32,
    pub segment_count_sit: u32,
    pub segment_count_nat: u32,
    pub segment_count_ssa: u32,
    pub segment_count_main: u32,
    pub segment0_blkaddr: u32,
    pub cp_blkaddr: u32,
    pub sit_blkaddr: u32,
    pub nat_blkaddr: u32,
    pub ssa_blkaddr: u32,
    pub main_blkaddr: u32,
    pub root_ino: u32,
    pub node_ino: u32,
    pub meta_ino: u32,
    pub volume_name: String,
}

/// Parse F2FS superblock
pub fn parse_f2fs_superblock(data: &[u8]) -> Result<F2fsSuperblock, &'static str> {
    if data.len() < 1536 {
        return Err("Data too small for F2FS superblock");
    }
    
    // F2FS superblock is at offset 1024 (0x400)
    let sb_offset = 0x400;
    let sb_data = &data[sb_offset..sb_offset + 512];
    
    // Verify magic number 0xF2F52010
    let magic = u32::from_le_bytes([sb_data[0], sb_data[1], sb_data[2], sb_data[3]]);
    if magic != 0xF2F52010 {
        return Err("Not an F2FS filesystem");
    }
    
    let major_ver = u16::from_le_bytes([sb_data[4], sb_data[5]]);
    let minor_ver = u16::from_le_bytes([sb_data[6], sb_data[7]]);
    
    let log_sectorsize = u32::from_le_bytes([sb_data[8], sb_data[9], sb_data[10], sb_data[11]]);
    let log_sectors_per_block = u32::from_le_bytes([sb_data[12], sb_data[13], sb_data[14], sb_data[15]]);
    let log_blocksize = u32::from_le_bytes([sb_data[16], sb_data[17], sb_data[18], sb_data[19]]);
    let log_blocks_per_seg = u32::from_le_bytes([sb_data[20], sb_data[21], sb_data[22], sb_data[23]]);
    
    let segs_per_sec = u32::from_le_bytes([sb_data[24], sb_data[25], sb_data[26], sb_data[27]]);
    let secs_per_zone = u32::from_le_bytes([sb_data[28], sb_data[29], sb_data[30], sb_data[31]]);
    let checksum_offset = u32::from_le_bytes([sb_data[32], sb_data[33], sb_data[34], sb_data[35]]);
    
    let block_count = u64::from_le_bytes([
        sb_data[36], sb_data[37], sb_data[38], sb_data[39],
        sb_data[40], sb_data[41], sb_data[42], sb_data[43],
    ]);
    
    let section_count = u32::from_le_bytes([sb_data[44], sb_data[45], sb_data[46], sb_data[47]]);
    let segment_count_ckpt = u32::from_le_bytes([sb_data[48], sb_data[49], sb_data[50], sb_data[51]]);
    let segment_count_sit = u32::from_le_bytes([sb_data[52], sb_data[53], sb_data[54], sb_data[55]]);
    let segment_count_nat = u32::from_le_bytes([sb_data[56], sb_data[57], sb_data[58], sb_data[59]]);
    let segment_count_ssa = u32::from_le_bytes([sb_data[60], sb_data[61], sb_data[62], sb_data[63]]);
    let segment_count_main = u32::from_le_bytes([sb_data[64], sb_data[65], sb_data[66], sb_data[67]]);
    
    let segment0_blkaddr = u32::from_le_bytes([sb_data[68], sb_data[69], sb_data[70], sb_data[71]]);
    let cp_blkaddr = u32::from_le_bytes([sb_data[72], sb_data[73], sb_data[74], sb_data[75]]);
    let sit_blkaddr = u32::from_le_bytes([sb_data[76], sb_data[77], sb_data[78], sb_data[79]]);
    let nat_blkaddr = u32::from_le_bytes([sb_data[80], sb_data[81], sb_data[82], sb_data[83]]);
    let ssa_blkaddr = u32::from_le_bytes([sb_data[84], sb_data[85], sb_data[86], sb_data[87]]);
    let main_blkaddr = u32::from_le_bytes([sb_data[88], sb_data[89], sb_data[90], sb_data[91]]);
    
    let root_ino = u32::from_le_bytes([sb_data[92], sb_data[93], sb_data[94], sb_data[95]]);
    let node_ino = u32::from_le_bytes([sb_data[96], sb_data[97], sb_data[98], sb_data[99]]);
    let meta_ino = u32::from_le_bytes([sb_data[100], sb_data[101], sb_data[102], sb_data[103]]);
    
    // Volume name at offset 384, 512 bytes
    let vol_name_end = sb_data[384..896].iter().position(|&b| b == 0).unwrap_or(512);
    let volume_name = String::from_utf8_lossy(&sb_data[384..384 + vol_name_end]).to_string();
    
    Ok(F2fsSuperblock {
        magic,
        major_ver,
        minor_ver,
        log_sectorsize,
        log_sectors_per_block,
        log_blocksize,
        log_blocks_per_seg,
        segs_per_sec,
        secs_per_zone,
        checksum_offset,
        block_count,
        section_count,
        segment_count_ckpt,
        segment_count_sit,
        segment_count_nat,
        segment_count_ssa,
        segment_count_main,
        segment0_blkaddr,
        cp_blkaddr,
        sit_blkaddr,
        nat_blkaddr,
        ssa_blkaddr,
        main_blkaddr,
        root_ino,
        node_ino,
        meta_ino,
        volume_name,
    })
}

// ============= SQUASHFS PARSER =============

/// SquashFS Superblock structure
#[derive(Debug, Clone)]
pub struct SquashfsSuperblock {
    pub inode_count: u32,
    pub modification_time: u32,
    pub block_size: u32,
    pub frag_count: u32,
    pub compression_id: u16,
    pub block_log: u16,
    pub flags: u16,
    pub id_count: u16,
    pub major_version: u16,
    pub minor_version: u16,
    pub root_inode_ref: u64,
    pub bytes_used: u64,
    pub id_table_start: u64,
    pub xattr_id_table_start: u64,
    pub inode_table_start: u64,
    pub dir_table_start: u64,
    pub frag_table_start: u64,
    pub lookup_table_start: u64,
}

/// Parse SquashFS superblock
pub fn parse_squashfs_superblock(data: &[u8]) -> Result<SquashfsSuperblock, &'static str> {
    if data.len() < 96 {
        return Err("Data too small for SquashFS superblock");
    }
    
    // Check for magic "hsqs" (little-endian) or "sqsh" (big-endian)
    let is_le = &data[0..4] == b"hsqs";
    let is_be = &data[0..4] == b"sqsh";
    
    if !is_le && !is_be {
        return Err("Not a SquashFS filesystem");
    }
    
    let read_u32 = |offset: usize| -> u32 {
        if is_le {
            u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]])
        } else {
            u32::from_be_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]])
        }
    };
    
    let read_u16 = |offset: usize| -> u16 {
        if is_le {
            u16::from_le_bytes([data[offset], data[offset+1]])
        } else {
            u16::from_be_bytes([data[offset], data[offset+1]])
        }
    };
    
    let read_u64 = |offset: usize| -> u64 {
        if is_le {
            u64::from_le_bytes([
                data[offset], data[offset+1], data[offset+2], data[offset+3],
                data[offset+4], data[offset+5], data[offset+6], data[offset+7],
            ])
        } else {
            u64::from_be_bytes([
                data[offset], data[offset+1], data[offset+2], data[offset+3],
                data[offset+4], data[offset+5], data[offset+6], data[offset+7],
            ])
        }
    };
    
    let inode_count = read_u32(0);
    let modification_time = read_u32(4);
    let block_size = read_u32(8);
    let frag_count = read_u32(12);
    let compression_id = read_u16(16);
    let block_log = read_u16(18);
    let flags = read_u16(20);
    let id_count = read_u16(22);
    let major_version = read_u16(24);
    let minor_version = read_u16(26);
    let root_inode_ref = read_u64(28);
    let bytes_used = read_u64(36);
    let id_table_start = read_u64(44);
    let xattr_id_table_start = read_u64(52);
    let inode_table_start = read_u64(60);
    let dir_table_start = read_u64(68);
    let frag_table_start = read_u64(76);
    let lookup_table_start = read_u64(84);
    
    Ok(SquashfsSuperblock {
        inode_count,
        modification_time,
        block_size,
        frag_count,
        compression_id,
        block_log,
        flags,
        id_count,
        major_version,
        minor_version,
        root_inode_ref,
        bytes_used,
        id_table_start,
        xattr_id_table_start,
        inode_table_start,
        dir_table_start,
        frag_table_start,
        lookup_table_start,
    })
}

// ============= ISO9660 PARSER =============

/// ISO9660 Volume Descriptor structure
#[derive(Debug, Clone)]
pub struct Iso9660VolumeDescriptor {
    pub descriptor_type: u8,
    pub standard_identifier: String,
    pub descriptor_version: u8,
    pub system_id: String,
    pub volume_id: String,
    pub space_size: u32,
    pub volume_set_size: u16,
    pub volume_sequence_number: u16,
    pub logical_block_size: u16,
    pub path_table_size: u32,
    pub root_directory_record: Iso9660DirectoryRecord,
}

/// ISO9660 Directory Record
#[derive(Debug, Clone)]
pub struct Iso9660DirectoryRecord {
    pub extent_location: u32,
    pub data_length: u32,
    pub file_flags: u8,
    pub file_ident: String,
}

/// Parse ISO9660 primary volume descriptor
pub fn parse_iso9660_volume_descriptor(data: &[u8]) -> Result<Iso9660VolumeDescriptor, &'static str> {
    if data.len() < 0x8800 {
        return Err("Data too small for ISO9660 volume descriptor");
    }
    
    // Primary Volume Descriptor at sector 16 (0x8000), type 1
    let pvd_offset = 0x8000;
    
    // Check for "CD001" identifier at offset 1
    if &data[pvd_offset + 1..pvd_offset + 6] != b"CD001" {
        return Err("Not an ISO9660 filesystem");
    }
    
    let descriptor_type = data[pvd_offset];
    let standard_identifier = String::from_utf8_lossy(&data[pvd_offset + 1..pvd_offset + 6]).to_string();
    let descriptor_version = data[pvd_offset + 6];
    
    // System ID (offset 8, 32 bytes)
    let system_id_end = data[pvd_offset + 8..pvd_offset + 40].iter().position(|&b| b == 0x20 || b == 0).unwrap_or(32);
    let system_id = String::from_utf8_lossy(&data[pvd_offset + 8..pvd_offset + 8 + system_id_end]).to_string();
    
    // Volume ID (offset 40, 32 bytes)
    let volume_id_end = data[pvd_offset + 40..pvd_offset + 72].iter().position(|&b| b == 0x20 || b == 0).unwrap_or(32);
    let volume_id = String::from_utf8_lossy(&data[pvd_offset + 40..pvd_offset + 40 + volume_id_end]).to_string();
    
    // Space size (offset 80, 4 bytes little-endian, also at 88 big-endian)
    let space_size = u32::from_le_bytes([
        data[pvd_offset + 80], data[pvd_offset + 81],
        data[pvd_offset + 82], data[pvd_offset + 83],
    ]);
    
    // Volume set size (offset 120, 2 bytes)
    let volume_set_size = u16::from_le_bytes([data[pvd_offset + 120], data[pvd_offset + 121]]);
    
    // Volume sequence number (offset 124, 2 bytes)
    let volume_sequence_number = u16::from_le_bytes([data[pvd_offset + 124], data[pvd_offset + 125]]);
    
    // Logical block size (offset 128, 2 bytes)
    let logical_block_size = u16::from_le_bytes([data[pvd_offset + 128], data[pvd_offset + 129]]);
    
    // Path table size (offset 132, 4 bytes)
    let path_table_size = u32::from_le_bytes([
        data[pvd_offset + 132], data[pvd_offset + 133],
        data[pvd_offset + 134], data[pvd_offset + 135],
    ]);
    
    // Root directory record starts at offset 156
    let root_record_offset = pvd_offset + 156;
    let extent_location = u32::from_le_bytes([
        data[root_record_offset + 2], data[root_record_offset + 3],
        data[root_record_offset + 4], data[root_record_offset + 5],
    ]);
    let data_length = u32::from_le_bytes([
        data[root_record_offset + 10], data[root_record_offset + 11],
        data[root_record_offset + 12], data[root_record_offset + 13],
    ]);
    let file_flags = data[root_record_offset + 25];
    
    // File identifier length at offset 32
    let file_ident_len = data[root_record_offset + 32] as usize;
    let file_ident = if file_ident_len > 0 {
        String::from_utf8_lossy(&data[root_record_offset + 33..root_record_offset + 33 + file_ident_len]).to_string()
    } else {
        String::new()
    };
    
    Ok(Iso9660VolumeDescriptor {
        descriptor_type,
        standard_identifier,
        descriptor_version,
        system_id,
        volume_id,
        space_size,
        volume_set_size,
        volume_sequence_number,
        logical_block_size,
        path_table_size,
        root_directory_record: Iso9660DirectoryRecord {
            extent_location,
            data_length,
            file_flags,
            file_ident,
        },
    })
}

// ============= JFS PARSER =============

/// JFS Superblock structure
#[derive(Debug, Clone)]
pub struct JfsSuperblock {
    pub magic: String,
    pub version: u32,
    pub aggregate_size: u64,
    pub aggregate_blocks: u64,
    pub block_size: u32,
    pub log_size: u32,
    pub mount_count: u32,
    pub state: u32,
    pub label: String,
}

/// Parse JFS superblock
pub fn parse_jfs_superblock(data: &[u8]) -> Result<JfsSuperblock, &'static str> {
    if data.len() < 0x8100 {
        return Err("Data too small for JFS superblock");
    }
    
    // JFS superblock at offset 0x8000
    let sb_offset = 0x8000;
    let sb_data = &data[sb_offset..sb_offset + 256];
    
    // Verify magic "JFS1"
    let magic = String::from_utf8_lossy(&sb_data[0..4]).to_string();
    if magic != "JFS1" {
        return Err("Not a JFS filesystem");
    }
    
    let version = u32::from_le_bytes([sb_data[4], sb_data[5], sb_data[6], sb_data[7]]);
    
    let aggregate_size = u64::from_le_bytes([
        sb_data[8], sb_data[9], sb_data[10], sb_data[11],
        sb_data[12], sb_data[13], sb_data[14], sb_data[15],
    ]);
    
    let aggregate_blocks = u64::from_le_bytes([
        sb_data[16], sb_data[17], sb_data[18], sb_data[19],
        sb_data[20], sb_data[21], sb_data[22], sb_data[23],
    ]);
    
    let block_size = u32::from_le_bytes([sb_data[24], sb_data[25], sb_data[26], sb_data[27]]);
    let log_size = u32::from_le_bytes([sb_data[28], sb_data[29], sb_data[30], sb_data[31]]);
    let mount_count = u32::from_le_bytes([sb_data[32], sb_data[33], sb_data[34], sb_data[35]]);
    let state = u32::from_le_bytes([sb_data[36], sb_data[37], sb_data[38], sb_data[39]]);
    
    // Label at offset 192, 16 bytes
    let label_end = sb_data[192..208].iter().position(|&b| b == 0).unwrap_or(16);
    let label = String::from_utf8_lossy(&sb_data[192..192 + label_end]).to_string();
    
    Ok(JfsSuperblock {
        magic,
        version,
        aggregate_size,
        aggregate_blocks,
        block_size,
        log_size,
        mount_count,
        state,
        label,
    })
}

// ============= REISERFS PARSER =============

/// ReiserFS Superblock structure
#[derive(Debug, Clone)]
pub struct ReiserfsSuperblock {
    pub block_count: u32,
    pub free_blocks: u32,
    pub root_block: u32,
    pub block_size: u32,
    pub oid_maxsize: u32,
    pub oid_cursize: u32,
    pub state: u32,
    pub hash_function: u32,
    pub label: String,
    pub uuid: [u8; 16],
}

/// Parse ReiserFS superblock
pub fn parse_reiserfs_superblock(data: &[u8]) -> Result<ReiserfsSuperblock, &'static str> {
    if data.len() < 0x8400 {
        return Err("Data too small for ReiserFS superblock");
    }
    
    // ReiserFS superblock at offset 0x8200
    let sb_offset = 0x8200;
    let sb_data = &data[sb_offset..sb_offset + 256];
    
    // Verify magic "ReIsErFs"
    if &sb_data[0..8] != b"ReIsErFs" {
        return Err("Not a ReiserFS filesystem");
    }
    
    let block_count = u32::from_le_bytes([sb_data[8], sb_data[9], sb_data[10], sb_data[11]]);
    let free_blocks = u32::from_le_bytes([sb_data[12], sb_data[13], sb_data[14], sb_data[15]]);
    let root_block = u32::from_le_bytes([sb_data[16], sb_data[17], sb_data[18], sb_data[19]]);
    let block_size = u32::from_le_bytes([sb_data[20], sb_data[21], sb_data[22], sb_data[23]]);
    let oid_maxsize = u32::from_le_bytes([sb_data[24], sb_data[25], sb_data[26], sb_data[27]]);
    let oid_cursize = u32::from_le_bytes([sb_data[28], sb_data[29], sb_data[30], sb_data[31]]);
    let state = u32::from_le_bytes([sb_data[32], sb_data[33], sb_data[34], sb_data[35]]);
    let hash_function = u32::from_le_bytes([sb_data[36], sb_data[37], sb_data[38], sb_data[39]]);
    
    // Label at offset 104, 16 bytes
    let label_end = sb_data[104..120].iter().position(|&b| b == 0).unwrap_or(16);
    let label = String::from_utf8_lossy(&sb_data[104..104 + label_end]).to_string();
    
    // UUID at offset 72, 16 bytes
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&sb_data[72..88]);
    
    Ok(ReiserfsSuperblock {
        block_count,
        free_blocks,
        root_block,
        block_size,
        oid_maxsize,
        oid_cursize,
        state,
        hash_function,
        label,
        uuid,
    })
}

// ============= CRAMFS PARSER =============

/// CRAMFS Superblock structure
#[derive(Debug, Clone)]
pub struct CramfsSuperblock {
    pub magic: u32,
    pub size: u32,
    pub flags: u32,
    pub future: u32,
    pub signature: [u8; 16],
    pub filesystem_id: u32,
    pub name: String,
}

/// Parse CRAMFS superblock
pub fn parse_cramfs_superblock(data: &[u8]) -> Result<CramfsSuperblock, &'static str> {
    if data.len() < 64 {
        return Err("Data too small for CRAMFS superblock");
    }
    
    // Verify magic 0x28CD3D45
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != 0x28CD3D45 {
        return Err("Not a CRAMFS filesystem");
    }
    
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let flags = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let future = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    
    let mut signature = [0u8; 16];
    signature.copy_from_slice(&data[16..32]);
    
    let filesystem_id = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);
    
    // Name at offset 40, 16 bytes
    let name_end = data[40..56].iter().position(|&b| b == 0).unwrap_or(16);
    let name = String::from_utf8_lossy(&data[40..40 + name_end]).to_string();
    
    Ok(CramfsSuperblock {
        magic,
        size,
        flags,
        future,
        signature,
        filesystem_id,
        name,
    })
}

// ============= MINIX PARSER =============

/// Minix Superblock structure
#[derive(Debug, Clone)]
pub struct MinixSuperblock {
    pub inodes: u16,
    pub zones: u16,
    pub imap_blocks: u16,
    pub zmap_blocks: u16,
    pub first_datazone: u16,
    pub log_zone_size: u16,
    pub max_size: u32,
    pub magic: u16,
    pub state: u16,
}

/// Parse Minix superblock
pub fn parse_minix_superblock(data: &[u8]) -> Result<MinixSuperblock, &'static str> {
    if data.len() < 32 {
        return Err("Data too small for Minix superblock");
    }
    
    let magic = u16::from_le_bytes([data[24], data[25]]);
    
    // Check for valid Minix magic numbers
    if ![0x137F, 0x138F, 0x2468, 0x2478].contains(&magic) {
        return Err("Not a Minix filesystem");
    }
    
    let inodes = u16::from_le_bytes([data[0], data[1]]);
    let zones = u16::from_le_bytes([data[2], data[3]]);
    let imap_blocks = u16::from_le_bytes([data[4], data[5]]);
    let zmap_blocks = u16::from_le_bytes([data[6], data[7]]);
    let first_datazone = u16::from_le_bytes([data[8], data[9]]);
    let log_zone_size = u16::from_le_bytes([data[10], data[11]]);
    let max_size = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let state = u16::from_le_bytes([data[26], data[27]]);
    
    Ok(MinixSuperblock {
        inodes,
        zones,
        imap_blocks,
        zmap_blocks,
        first_datazone,
        log_zone_size,
        max_size,
        magic,
        state,
    })
}

// ============= UDF PARSER =============

/// UDF Volume Structure Descriptor
#[derive(Debug, Clone)]
pub struct UdfVolumeDescriptor {
    pub descriptor_type: u32,
    pub standard_identifier: String,
    pub descriptor_version: u8,
    pub volume_identifier: String,
    pub logical_block_size: u32,
}

/// Parse UDF volume descriptor
pub fn parse_udf_volume_descriptor(data: &[u8]) -> Result<UdfVolumeDescriptor, &'static str> {
    if data.len() < 0x8200 {
        return Err("Data too small for UDF volume descriptor");
    }
    
    // Check for NSR0, NSR1, NSR2, or NSR3 identifier at offset 0x8801
    let nsr_offset = 0x8800;
    if &data[nsr_offset + 1..nsr_offset + 6] != b"NSR0" 
        && &data[nsr_offset + 1..nsr_offset + 6] != b"NSR1"
        && &data[nsr_offset + 1..nsr_offset + 6] != b"NSR2"
        && &data[nsr_offset + 1..nsr_offset + 6] != b"NSR3" {
        return Err("Not a UDF filesystem");
    }
    
    let descriptor_type = u32::from_le_bytes([
        data[nsr_offset], data[nsr_offset + 1],
        data[nsr_offset + 2], data[nsr_offset + 3],
    ]);
    
    let standard_identifier = String::from_utf8_lossy(&data[nsr_offset + 1..nsr_offset + 6]).to_string();
    let descriptor_version = data[nsr_offset + 6];
    
    // Volume identifier at offset 8, 32 bytes
    let vol_id_end = data[nsr_offset + 8..nsr_offset + 40].iter().position(|&b| b == 0).unwrap_or(32);
    let volume_identifier = String::from_utf8_lossy(&data[nsr_offset + 8..nsr_offset + 8 + vol_id_end]).to_string();
    
    // Logical block size at offset 2048 in the actual VSD
    let logical_block_size = 2048; // Standard for UDF
    
    Ok(UdfVolumeDescriptor {
        descriptor_type,
        standard_identifier,
        descriptor_version,
        volume_identifier,
        logical_block_size,
    })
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
    fn test_apfs_detection() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"NXSB");
        assert_eq!(detect_filesystem(&data), FsType::Apfs);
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
    fn test_zfs_detection() {
        let mut data = vec![0u8; 0x4004];
        data[0x200] = 0x00;
        data[0x201] = 0x0B;
        data[0x202] = 0xA1;
        data[0x203] = 0x0C;
        assert_eq!(detect_filesystem(&data), FsType::Zfs);
    }

    #[test]
    fn test_hfsplus_detection() {
        let mut data = vec![0u8; 0x500];
        data[0x400] = b'H';
        data[0x401] = b'+';
        assert_eq!(detect_filesystem(&data), FsType::HfsPlus);
    }

    #[test]
    fn test_f2fs_detection() {
        let mut data = vec![0u8; 0x500];
        data[0x400] = 0x10;
        data[0x401] = 0x20;
        data[0x402] = 0xF5;
        data[0x403] = 0xF2;
        assert_eq!(detect_filesystem(&data), FsType::F2fs);
    }

    #[test]
    fn test_squashfs_detection() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"hsqs");
        assert_eq!(detect_filesystem(&data), FsType::Squashfs);
    }

    #[test]
    fn test_iso9660_detection() {
        let mut data = vec![0u8; 0x8100];
        data[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(detect_filesystem(&data), FsType::Iso9660);
    }

    #[test]
    fn test_jfs_detection() {
        let mut data = vec![0u8; 0x8100];
        data[0x8000..0x8004].copy_from_slice(b"JFS1");
        assert_eq!(detect_filesystem(&data), FsType::Jfs);
    }

    #[test]
    fn test_reiserfs_detection() {
        let mut data = vec![0u8; 0x8300];
        data[0x8200..0x8208].copy_from_slice(b"ReIsErFs");
        assert_eq!(detect_filesystem(&data), FsType::Reiserfs);
    }

    #[test]
    fn test_cramfs_detection() {
        let mut data = vec![0u8; 64];
        data[0] = 0x45;
        data[1] = 0x3D;
        data[2] = 0xCD;
        data[3] = 0x28;
        assert_eq!(detect_filesystem(&data), FsType::Cramfs);
    }

    #[test]
    fn test_minix_detection() {
        let mut data = vec![0u8; 32];
        data[24] = 0x7F;
        data[25] = 0x13;
        assert_eq!(detect_filesystem(&data), FsType::Minix);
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
        assert_eq!(format!("{}", FsType::Xfs), "XFS");
        assert_eq!(format!("{}", FsType::Apfs), "APFS");
    }

    #[test]
    fn test_ext4_superblock_parsing() {
        let mut data = vec![0u8; 8192];
        
        // Set magic number
        data[0x438] = 0x53;
        data[0x439] = 0xEF;
        
        // Set block size (1024 bytes, encoded as 0)
        data[0x18] = 0x00;
        data[0x19] = 0x00;
        data[0x1A] = 0x00;
        data[0x1B] = 0x00;
        
        // Set total blocks
        data[0x20] = 0x00;
        data[0x21] = 0x01;
        data[0x22] = 0x00;
        data[0x23] = 0x00;
        
        // Set total inodes
        data[0x28] = 0x10;
        data[0x29] = 0x00;
        data[0x2A] = 0x00;
        data[0x2B] = 0x00;
        
        // Set first data block
        data[0x14] = 0x01;
        data[0x15] = 0x00;
        data[0x16] = 0x00;
        data[0x17] = 0x00;
        
        // Set inode size
        data[0x58] = 0x80;
        data[0x59] = 0x00;
        
        // Set volume name
        data[0x78..0x78 + 4].copy_from_slice(b"root");
        
        let superblock = parse_ext4_superblock(&data).unwrap();
        assert_eq!(superblock.block_size, 1024);
        assert_eq!(superblock.volume_name, "root");
        assert_eq!(superblock.inode_size, 128);
    }

    #[test]
    fn test_ext4_inode_helpers() {
        let inode = Ext4Inode {
            mode: 0x41ED, // Directory with permissions 0755
            uid: 1000,
            gid: 1000,
            size: 4096,
            atime: 1234567890,
            mtime: 1234567890,
            ctime: 1234567890,
            links: 2,
            blocks: 8,
            flags: 0,
            osd2: 0,
            block_pointers: [0; 15],
            generation: 0,
            file_acl: 0,
            dir_acl: 0,
            fragment_address: 0,
        };
        
        assert!(inode.is_dir());
        assert!(!inode.is_file());
        assert!(!inode.is_symlink());
        
        // Test file type names
        assert_eq!(ext4_file_type_name(1), "File");
        assert_eq!(ext4_file_type_name(2), "Directory");
        assert_eq!(ext4_file_type_name(7), "Symlink");
    }

    #[test]
    fn test_btrfs_superblock_parsing() {
        let mut data = vec![0u8; 0x10200];
        
        // Set magic
        data[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        
        // Set total bytes
        data[0x10048] = 0x00;
        data[0x10049] = 0x00;
        data[0x1004A] = 0x00;
        data[0x1004B] = 0x01;
        
        // Set sector size (4096)
        data[0x10080] = 0x00;
        data[0x10081] = 0x10;
        data[0x10082] = 0x00;
        data[0x10083] = 0x00;
        
        // Set label
        data[0x10133..0x10133 + 6].copy_from_slice(b"BTRTST");
        
        let sb = parse_btrfs_superblock(&data).unwrap();
        assert_eq!(sb.sector_size, 4096);
        assert_eq!(sb.label, "BTRTST");
    }

    #[test]
    fn test_xfs_superblock_parsing() {
        let mut data = vec![0u8; 512];
        
        // Set magic
        data[0..4].copy_from_slice(b"XFSB");
        
        // Set block size (4096)
        data[16] = 0x00;
        data[17] = 0x00;
        data[18] = 0x10;
        data[19] = 0x00;
        
        // Set label
        data[140..140 + 4].copy_from_slice(b"XFST");
        
        let sb = parse_xfs_superblock(&data).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.label, "XFST");
    }

    #[test]
    fn test_apfs_superblock_parsing() {
        let mut data = vec![0u8; 4096];
        
        // Set magic
        data[0..4].copy_from_slice(b"NXSB");
        
        // Set block size (4096)
        data[64] = 0x00;
        data[65] = 0x10;
        data[66] = 0x00;
        data[67] = 0x00;
        
        let sb = parse_apfs_superblock(&data).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.fs_count, 0);
    }

    #[test]
    fn test_squashfs_superblock_parsing() {
        let mut data = vec![0u8; 96];
        
        // Set magic
        data[0..4].copy_from_slice(b"hsqs");
        
        // Set block size (128KB = 0x20000)
        data[8] = 0x00;
        data[9] = 0x00;
        data[10] = 0x02;
        data[11] = 0x00;
        
        // Set major/minor version
        data[24] = 0x04;
        data[25] = 0x00;
        data[26] = 0x00;
        data[27] = 0x00;
        
        let sb = parse_squashfs_superblock(&data).unwrap();
        assert_eq!(sb.block_size, 131072);
        assert_eq!(sb.major_version, 4);
    }

    #[test]
    fn test_f2fs_superblock_parsing() {
        let mut data = vec![0u8; 1536];
        
        // Set magic at offset 0x400
        data[0x400] = 0x10;
        data[0x401] = 0x20;
        data[0x402] = 0xF5;
        data[0x403] = 0xF2;
        
        // Set major version
        data[0x404] = 0x01;
        data[0x405] = 0x00;
        
        // Set volume name
        data[0x400 + 384..0x400 + 384 + 5].copy_from_slice(b"F2FST");
        
        let sb = parse_f2fs_superblock(&data).unwrap();
        assert_eq!(sb.magic, 0xF2F52010);
        assert_eq!(sb.major_ver, 1);
        assert_eq!(sb.volume_name, "F2FST");
    }

    #[test]
    fn test_cramfs_superblock_parsing() {
        let mut data = vec![0u8; 64];
        
        // Set magic
        data[0] = 0x45;
        data[1] = 0x3D;
        data[2] = 0xCD;
        data[3] = 0x28;
        
        // Set size
        data[4] = 0x00;
        data[5] = 0x01;
        data[6] = 0x00;
        data[7] = 0x00;
        
        let sb = parse_cramfs_superblock(&data).unwrap();
        assert_eq!(sb.magic, 0x28CD3D45);
        assert_eq!(sb.size, 65536);
    }

    #[test]
    fn test_minix_superblock_parsing() {
        let mut data = vec![0u8; 32];
        
        // Set magic
        data[24] = 0x7F;
        data[25] = 0x13;
        
        // Set inodes
        data[0] = 0x00;
        data[1] = 0x10;
        
        let sb = parse_minix_superblock(&data).unwrap();
        assert_eq!(sb.magic, 0x137F);
        assert_eq!(sb.inodes, 4096);
    }

    #[test]
    fn test_jfs_superblock_parsing() {
        let mut data = vec![0u8; 0x8100];
        
        // Set magic at offset 0x8000
        data[0x8000..0x8004].copy_from_slice(b"JFS1");
        
        // Set version
        data[0x8004] = 0x01;
        data[0x8005] = 0x00;
        data[0x8006] = 0x00;
        data[0x8007] = 0x00;
        
        // Set block size (4096)
        data[0x8000 + 24] = 0x00;
        data[0x8000 + 25] = 0x10;
        data[0x8000 + 26] = 0x00;
        data[0x8000 + 27] = 0x00;
        
        let sb = parse_jfs_superblock(&data).unwrap();
        assert_eq!(sb.magic, "JFS1");
        assert_eq!(sb.block_size, 4096);
    }

    #[test]
    fn test_reiserfs_superblock_parsing() {
        let mut data = vec![0u8; 0x8400];
        
        // Set magic at offset 0x8200
        data[0x8200..0x8208].copy_from_slice(b"ReIsErFs");
        
        // Set block count
        data[0x8200 + 8] = 0x00;
        data[0x8200 + 9] = 0x01;
        data[0x8200 + 10] = 0x00;
        data[0x8200 + 11] = 0x00;
        
        // Set block size (4096)
        data[0x8200 + 20] = 0x00;
        data[0x8200 + 21] = 0x10;
        data[0x8200 + 22] = 0x00;
        data[0x8200 + 23] = 0x00;
        
        let sb = parse_reiserfs_superblock(&data).unwrap();
        assert_eq!(sb.block_count, 65536);
        assert_eq!(sb.block_size, 4096);
    }
}