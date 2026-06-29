//! OmniFS CLI - Universal File System Detection Tool

use clap::{Parser, Subcommand};
use colored::*;
use omnifs_core::{detect_filesystem, FsType};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

#[derive(Parser)]
#[command(name = "omnifs-cli")]
#[command(about = "Universal File System Detection Tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Detect file system type of a device/partition
    Detect {
        /// Device path (e.g., \\\\.\\C: or /dev/sda1)
        device: String,
    },
    /// List available drives (Windows only for now)
    List,
    /// Show file tree of a device (NTFS only for now)
    Tree {
        /// Device path (e.g., \\\\.\\C:)
        device: String,
        /// Maximum depth to display (default: 2)
        #[arg(short, long, default_value = "2")]
        depth: usize,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Detect { device } => {
            if let Err(e) = detect_device(&device) {
                eprintln!("{} {}", "Error:".red().bold(), e);
                std::process::exit(1);
            }
        }
        Commands::List => {
            if let Err(e) = list_drives() {
                eprintln!("{} {}", "Error:".red().bold(), e);
                std::process::exit(1);
            }
        }
        Commands::Tree { device, depth: _ } => {
            if let Err(e) = show_tree(&device) {
                eprintln!("{} {}", "Error:".red().bold(), e);
                std::process::exit(1);
            }
        }
    }
}

fn detect_device(device_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("{} {}", "Scanning device:".cyan().bold(), device_path);

    let mut file = File::open(device_path)?;
    let mut buffer = vec![0u8; 128 * 1024];
    let bytes_read = file.read(&mut buffer)?;

    if bytes_read < 512 {
        return Err("Device too small or unreadable".into());
    }

    println!("{} {} bytes", "Read:".green(), bytes_read);

    let fs_type = detect_filesystem(&buffer[..bytes_read]);

    println!();
    print!("{} ", "File System:".yellow().bold());
    
    match fs_type {
        FsType::Unknown => println!("{}", "Unknown".red().bold()),
        _ => println!("{}", format!("{}", fs_type).green().bold()),
    }

    println!();
    println!("{}", "Details:".cyan().underline());
    match fs_type {
        FsType::Ntfs => println!("  • Windows NT File System"),
        FsType::Fat32 => println!("  • File Allocation Table 32-bit"),
        FsType::Exfat => println!("  • Extended File Allocation Table"),
        FsType::Ext2 | FsType::Ext3 | FsType::Ext4 => {
            println!("  • Linux Extended File System");
            if fs_type == FsType::Ext4 {
                println!("  • Features: Journaling, Extents, Delayed Allocation");
            }
        }
        FsType::Btrfs => println!("  • B-Tree File System (Copy-on-Write)"),
        FsType::Xfs => println!("  • High-performance Journaling File System"),
        FsType::Zfs => println!("  • Zettabyte File System"),
        FsType::Apfs => println!("  • Apple File System"),
        FsType::HfsPlus => println!("  • Mac OS Extended (Journaled)"),
        FsType::Refs => println!("  • Resilient File System"),
        FsType::F2fs => println!("  • Flash-Friendly File System"),
        _ => println!("  • Specialized or legacy file system"),
    }

    Ok(())
}

fn list_drives() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", "Available Drives:".cyan().bold());
    println!("{}", "=================".cyan());

    for letter in b'A'..=b'Z' {
        let drive_path = format!("\\\\.\\{}:", letter as char);
        
        if let Ok(mut file) = File::open(&drive_path) {
            let mut buffer = vec![0u8; 128 * 1024];
            if let Ok(bytes_read) = file.read(&mut buffer) {
                if bytes_read >= 512 {
                    let fs_type = detect_filesystem(&buffer[..bytes_read]);
                    
                    print!("  {}: ", format!("{}:", letter as char).bold());
                    match fs_type {
                        FsType::Unknown => println!("{}", "Unknown".red()),
                        _ => println!("{}", format!("{}", fs_type).green()),
                    }
                }
            }
        }
    }

    Ok(())
}

fn show_tree(device_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("{} {}", "Reading device:".cyan().bold(), device_path);

    let mut file = File::open(device_path)?;

    // Read boot sector
    let mut boot_sector = vec![0u8; 512];
    file.read_exact(&mut boot_sector)?;

    let fs_type = detect_filesystem(&boot_sector);

    if fs_type != FsType::Ntfs {
        return Err(format!("Tree command only supports NTFS for now. Detected: {}", fs_type).into());
    }

    println!("{} NTFS", "File System:".green().bold());
    println!();

    // Parse boot sector to get MFT location
    let (mft_offset, bytes_per_sector) = omnifs_core::parse_ntfs_boot_sector(&boot_sector)?;
    println!("{} {} bytes ({} GB)", 
        "MFT Location:".yellow(), 
        mft_offset,
        mft_offset / (1024 * 1024 * 1024)
    );
    println!("{} {} bytes", "Sector Size:".yellow(), bytes_per_sector);
    println!();

    // Seek to MFT
    file.seek(SeekFrom::Start(mft_offset))?;

    // Read MFT entries
    let mft_buffer_size = 100 * 1024;
    let mut mft_buffer = vec![0u8; mft_buffer_size];
    let bytes_read = file.read(&mut mft_buffer)?;

    println!("{} {} bytes", "Read from MFT:".green(), bytes_read);
    println!();

    println!("{}", "File Tree:".cyan().bold());
    println!("{}", "==========".cyan());

    let mut files_found = 0;
    let mut offset = 0;

    for _entry_num in 0..100 {
        if offset + 1024 > bytes_read {
            break;
        }

        if let Some(flags) = omnifs_core::read_mft_entry(&mft_buffer, offset) {
            if let Some(filename) = omnifs_core::extract_filename_from_mft(&mft_buffer[offset..offset + 1024]) {
                let is_dir = omnifs_core::is_directory(flags);
                
                // Try to get metadata
let mut file_size = 0u64;
let mut modified_time = 0u64;

if let Some((created, modified, size_or_accessed)) = omnifs_core::extract_file_metadata(&mft_buffer[offset..offset + 1024]) {
    if is_dir {
        modified_time = modified;
    } else {
        file_size = size_or_accessed;
        modified_time = modified;
    }
}

if filename.starts_with('$') {
    println!("  🔧 {} [System]", filename.dimmed());
} else if is_dir {
    print!("  📁 {}", filename.blue().bold());
    if modified_time > 0 {
        let unix_time = omnifs_core::filetime_to_unix(modified_time);
        if unix_time > 0 {
            use std::time::{Duration, UNIX_EPOCH};
            let datetime = UNIX_EPOCH + Duration::from_secs(unix_time);
            if let Ok(duration) = datetime.duration_since(UNIX_EPOCH) {
                let secs = duration.as_secs() as i64;
                // Simple date formatting
                let days = secs / 86400;
                let year = 1970 + (days / 365);
                let month = ((days % 365) / 30) + 1;
                let day = ((days % 365) % 30) + 1;
                println!(" {}-{:02}-{:02}", year, month, day);
            } else {
                println!();
            }
        } else {
            println!();
        }
    } else {
        println!();
    }
} else {
    print!("  📄 {}", filename);
    if file_size > 0 {
        print!(" ({})", omnifs_core::format_size(file_size).dimmed());
    }
    if modified_time > 0 {
        let unix_time = omnifs_core::filetime_to_unix(modified_time);
        if unix_time > 0 {
            use std::time::{Duration, UNIX_EPOCH};
            let datetime = UNIX_EPOCH + Duration::from_secs(unix_time);
            if let Ok(duration) = datetime.duration_since(UNIX_EPOCH) {
                let secs = duration.as_secs() as i64;
                let days = secs / 86400;
                let year = 1970 + (days / 365);
                let month = ((days % 365) / 30) + 1;
                let day = ((days % 365) % 30) + 1;
                print!(" {}-{:02}-{:02}", year, month, day);
            }
        }
    }
    println!();
}
                files_found += 1;
            }
        }

        offset += 1024;
    }

    println!();
    println!("{} {} files/directories", "Found:".green().bold(), files_found);

    Ok(())
}