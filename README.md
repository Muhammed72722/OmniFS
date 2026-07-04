# OmniFS - Universal File System Bridge

<div align="center">

**Read, detect, and manage ANY file system from ANY platform.**

[![Rust](https://img.shields.io/badge/Rust-1.70+-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)]()

</div>

---

## 🚀 What is OmniFS?

OmniFS is a **cross-platform file system toolkit** with both CLI and GUI interfaces that lets you:

- 🔍 **Detect** file system types automatically (NTFS, ext4, Btrfs, XFS, ZFS, APFS, and 15+ more)
- 📂 **Browse** files and directories on any disk, even if your OS doesn't natively support it
- 📊 **Analyze** disk structures, metadata, and file attributes
- 🎨 **Visualize** disk contents with a beautiful GUI (coming soon)
- 🔄 **Work** across Windows, Linux, and macOS with a single tool

**No more "I can't read this disk" problems.**

---

## ✨ Features

### Currently Working
- ✅ **Universal Detection** - Identify 21+ file system formats from magic numbers
- ✅ **NTFS Parser** - Read MFT entries, extract long filenames, timestamps, and file sizes
- ✅ **ext4 Parser** - Superblock, block group descriptors, inode reading, directory parsing
- ✅ **Btrfs/XFS/APFS/HFS+/F2FS/SquashFS Parsers** - Superblock parsing for all major formats
- ✅ **Cross-Platform CLI** - Works on Windows, Linux, and macOS
- ✅ **Modern GUI** - Beautiful egui-based interface with dark/light mode
- ✅ **Human-Readable Output** - Beautiful terminal formatting with colors and emojis
- ✅ **Scan History** - Quick access to recently scanned devices
- ✅ **Detailed FS Info** - Platform info, features, and technical details for each format

---

## 📸 Demo

### CLI Usage

```bash
# Detect file system
$ omnifs-cli detect \\.\C:
Scanning device: \\.\C:
Read: 131072 bytes

File System: NTFS

Details:
  • Windows NT File System

# Browse files with metadata
$ omnifs-cli tree \\.\C:
Reading device: \\.\C:
File System: NTFS

MFT Location: 3221225472 bytes (3 GB)
Sector Size: 512 bytes

File Tree:
==========
  🔧 $MFT [System]
  🔧 $MFTMirr [System]
  📁 PowerGrid 2026-06-05
  📄 Forecast.json (8.03 KB) 2026-07-14
  📁 D3DSCache 2026-06-05
  📄 System.Windows.Forms.ni.dll (256.03 KB) 2026-06-12
  
Found: 88 files/directories
```

### GUI Preview

```
┌─────────────────────────────────────────────────────────┐
│  🔍 OmniFS              [Dark Mode: ✓] [🔄 Reset]      │
│     Universal File System Detection Tool                │
├─────────────────────────────────────────────────────────┤
│  📁 Device Path: [/dev/sda1____________] [🔎 Scan]     │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  📀 ext4                          ✓ Detected            │
│  Linux Extended File System 4                           │
│  Platform: Linux                                        │
│                                                         │
│  ✨ Features ▼                                          │
│    • Journaling                                         │
│    • Extents                                            │
│    • Delayed allocation                                 │
│    • Large volume support                               │
│                                                         │
│  📊 Technical Details ▼                                 │
│    Bytes analyzed: 131072                               │
│    Confidence: 100%                                     │
├─────────────────────────────────────────────────────────┤
│  📜 Recent Scans ▼                                      │
│    🐧 /dev/sda1 - ext4                                  │
│    🪟 \\\\.\\C: - NTFS                                    │
├─────────────────────────────────────────────────────────┤
│  📚 Supported File Systems ▼                            │
│    🪟 NTFS 💾 FAT32 💾 exFAT 🐧 ext2 🐧 ext3 🐧 ext4   │
│    🐧 Btrfs 🐧 XFS ☀️ ZFS 🍎 APFS 🍎 HFS+ 🪟 ReFS     │
│    📱 F2FS 📦 SquashFS 💿 UDF 💿 ISO9660 📦 CRAMFS    │
│    📚 Minix 📝 JFS 🌲 ReiserFS                          │
└─────────────────────────────────────────────────────────┘
```

---

## 🛠️ Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/Muhammed72722/OmniFS.git
cd OmniFS

# Build CLI
cargo build --release

# Build GUI (coming soon)
cargo tauri build
```

### Requirements
- Rust 1.70+
- Administrator/root privileges (for raw disk access)
- For GUI: Node.js 18+ (coming soon)

---

## 📖 Usage

### CLI Commands

```bash
# Detect file system
omnifs-cli detect \\.\C:          # Windows
sudo ./omnifs-cli detect /dev/sda1  # Linux

# List all drives
omnifs-cli list

# Browse files (NTFS)
omnifs-cli tree \\.\C:
```

### GUI (Coming Soon)

```bash
# Launch GUI
omnifs-gui

# Or with specific disk
omnifs-gui --disk \\.\D:
```

---

## 🎯 Supported File Systems

| Format | Detection | Reading | Writing | Notes |
|--------|-----------|---------|---------|-------|
| **NTFS** | ✅ | ✅ | 🔜 | Full MFT parsing, long filenames |
| **FAT32** | ✅ | 🔜 | 🔜 | Universal compatibility |
| **exFAT** | ✅ | 🔜 | 🔜 | Large file support |
| **ext4** | ✅ | 🔜 | 🔜 | Linux standard |
| **Btrfs** | ✅ | 🔜 | 🔜 | Copy-on-write, snapshots |
| **XFS** | ✅ | 🔜 | 🔜 | High performance |
| **ZFS** | ✅ | 🔜 | 🔜 | Enterprise-grade |
| **APFS** | ✅ | 🔜 | 🔜 | Apple modern FS |
| **HFS+** | ✅ | 🔜 | 🔜 | Apple legacy FS |
| **ReFS** | ✅ | 🔜 | 🔜 | Windows resilient FS |
| **F2FS** | ✅ | 🔜 | 🔜 | Flash-friendly |
| **SquashFS** | ✅ | 🔜 | 🔜 | Compressed, read-only |
| **ISO9660** | ✅ | 🔜 | 🔜 | CD/DVD images |
| **UDF** | ✅ | 🔜 | 🔜 | DVD/Blu-ray |
| **JFS** | ✅ | 🔜 | 🔜 | IBM/Linux |
| **ReiserFS** | ✅ | 🔜 | 🔜 | Legacy Linux |
| **CRAMFS** | ✅ | 🔜 | 🔜 | Embedded systems |
| **Minix** | ✅ | 🔜 | 🔜 | Educational OS |

**Legend:** ✅ Working | 🔜 Coming Soon

---

## 🏗️ Architecture

```
OmniFS/
├── omnifs-core/       # Platform-independent file system parsing
│   ├── lib.rs         # Core detection and parsing logic
│   └── ntfs.rs        # NTFS MFT parser (working)
│
├── omnifs-cli/        # Command-line interface
│   └── main.rs        # CLI commands (detect, list, tree)
│
├── omnifs-gui/        # Graphical interface (coming soon)
│   ├── src-tauri/     # Tauri backend (Rust)
│   └── src/           # Frontend (TypeScript/React)
│
└── omnifs-drivers/    # Platform-specific drivers (future)
    ├── windows/       # Windows kernel drivers
    ├── linux/         # Linux FUSE/kernel modules
    └── macos/         # macOS FUSE
```

---

## 🎨 GUI Roadmap

The GUI will be built with **Tauri** (Rust + Web frontend) for:
- ⚡ Lightweight (10x smaller than Electron)
- 🔒 Secure by default
- 🚀 Native performance
- 🎨 Modern web technologies (React/Vue/Svelte)

### Planned GUI Features
1. **Disk Overview Dashboard**
   - Visual disk usage bars
   - File system type indicators
   - Quick health checks

2. **File Browser**
   - Tree view with icons
   - File metadata display
   - Search and filter
   - Drag & drop extraction

3. **Disk Analyzer**
   - Visual disk space usage
   - Large file finder
   - Duplicate file detector

4. **Recovery Tools**
   - Deleted file recovery
   - Corrupted disk repair
   - Data export

---

## 🤝 Contributing

Contributions are welcome! This is a massive project, and we need help with:

- 🐛 Bug reports and fixes
- 📚 Documentation improvements
- 🆕 New file system implementations
- 🧪 Test cases for different formats
- 💡 Feature suggestions
- 🎨 GUI design and development

Please open an issue or submit a pull request!

---

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

---

## 🙏 Acknowledgments

- [NTFS Documentation](https://docs.microsoft.com/en-us/windows/win32/fileio/master-file-table) by Microsoft
- [The Linux Kernel](https://www.kernel.org/) for ext4/Btrfs/XFS implementations
- [Tauri](https://tauri.app/) for the GUI framework
- [Rust Community](https://www.rust-lang.org/) for an amazing ecosystem

---

<div align="center">

**Built with ❤️ in Rust**

[Report Bug](https://github.com/Muhammed72722/OmniFS/issues) · [Request Feature](https://github.com/Muhammed72722/OmniFS/issues)

</div>