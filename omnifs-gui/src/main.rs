//! OmniFS GUI - Modern Universal File System Detection Tool
//! 
//! A beautiful, modern GUI application for detecting and analyzing file systems.

use eframe::egui;
use omnifs_core::{detect_filesystem, FsType};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

#[derive(Default, Serialize, Deserialize)]
pub struct OmniFsApp {
    // Device selection
    device_path: String,
    detected_fs: Option<FsType>,
    scan_result: Option<ScanResult>,
    error_message: Option<String>,
    
    // UI state
    scanning: bool,
    show_details: bool,
    dark_mode: bool,
    
    // History
    recent_scans: Vec<ScanHistoryItem>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub fs_type: FsType,
    pub bytes_read: usize,
    pub confidence: f32,
    pub details: FsDetails,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FsDetails {
    pub name: String,
    pub description: String,
    pub platform: String,
    pub features: Vec<String>,
    pub color: ColorScheme,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ColorScheme {
    pub primary: [f32; 3],
    pub secondary: [f32; 3],
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScanHistoryItem {
    pub path: String,
    pub fs_type: FsType,
    pub timestamp: u64,
}

impl Default for OmniFsApp {
    fn default() -> Self {
        Self {
            device_path: String::new(),
            detected_fs: None,
            scan_result: None,
            error_message: None,
            scanning: false,
            show_details: true,
            dark_mode: true,
            recent_scans: Vec::new(),
        }
    }
}

impl OmniFsApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Customize fonts and style
        let mut style = (*cc.egui_ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 8.0);
        style.visuals.button_frame = true;
        style.visuals.rounding = egui::Rounding::same(8.0);
        cc.egui_ctx.set_style(style);
        
        // Try to load previous state
        if let Some(storage) = cc.storage {
            return eframe::get_value(storage, eframe::APP_KEY).unwrap_or_default();
        }
        Self::default()
    }
    
    fn scan_device(&mut self) {
        if self.device_path.is_empty() {
            self.error_message = Some("Please enter a device path".to_string());
            return;
        }
        
        self.scanning = true;
        self.error_message = None;
        
        match File::open(&self.device_path) {
            Ok(mut file) => {
                let mut buffer = vec![0u8; 128 * 1024];
                match file.read(&mut buffer) {
                    Ok(bytes_read) if bytes_read >= 512 => {
                        let fs_type = detect_filesystem(&buffer[..bytes_read]);
                        
                        self.detected_fs = Some(fs_type);
                        self.scan_result = Some(ScanResult {
                            fs_type,
                            bytes_read,
                            confidence: if fs_type == FsType::Unknown { 0.0 } else { 1.0 },
                            details: self.get_fs_details(fs_type),
                        });
                        
                        // Add to history
                        self.recent_scans.push(ScanHistoryItem {
                            path: self.device_path.clone(),
                            fs_type,
                            timestamp: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                        });
                        
                        // Keep only last 10 items
                        if self.recent_scans.len() > 10 {
                            self.recent_scans.remove(0);
                        }
                    }
                    Ok(_) => {
                        self.error_message = Some("Device too small or unreadable".to_string());
                    }
                    Err(e) => {
                        self.error_message = Some(format!("Failed to read device: {}", e));
                    }
                }
            }
            Err(e) => {
                self.error_message = Some(format!("Failed to open device: {}", e));
            }
        }
        
        self.scanning = false;
    }
    
    fn get_fs_details(&self, fs_type: FsType) -> FsDetails {
        match fs_type {
            FsType::Ntfs => FsDetails {
                name: "NTFS".to_string(),
                description: "Windows NT File System".to_string(),
                platform: "Windows".to_string(),
                features: vec![
                    "Journaling".to_string(),
                    "File-level encryption".to_string(),
                    "Compression".to_string(),
                    "Large volume support".to_string(),
                ],
                color: ColorScheme { primary: [0.2, 0.6, 1.0], secondary: [0.1, 0.4, 0.8] },
            },
            FsType::Fat32 => FsDetails {
                name: "FAT32".to_string(),
                description: "File Allocation Table 32-bit".to_string(),
                platform: "Cross-platform".to_string(),
                features: vec![
                    "Universal compatibility".to_string(),
                    "Simple structure".to_string(),
                    "Limited to 4GB files".to_string(),
                ],
                color: ColorScheme { primary: [1.0, 0.7, 0.2], secondary: [0.8, 0.5, 0.1] },
            },
            FsType::Exfat => FsDetails {
                name: "exFAT".to_string(),
                description: "Extended File Allocation Table".to_string(),
                platform: "Cross-platform".to_string(),
                features: vec![
                    "Large file support".to_string(),
                    "Flash-optimized".to_string(),
                    "No journaling".to_string(),
                ],
                color: ColorScheme { primary: [1.0, 0.6, 0.3], secondary: [0.8, 0.4, 0.2] },
            },
            FsType::Ext2 => FsDetails {
                name: "ext2".to_string(),
                description: "Linux Extended File System 2".to_string(),
                platform: "Linux".to_string(),
                features: vec![
                    "No journaling".to_string(),
                    "Fast on flash media".to_string(),
                    "Legacy system".to_string(),
                ],
                color: ColorScheme { primary: [0.9, 0.5, 0.3], secondary: [0.7, 0.3, 0.2] },
            },
            FsType::Ext3 => FsDetails {
                name: "ext3".to_string(),
                description: "Linux Extended File System 3".to_string(),
                platform: "Linux".to_string(),
                features: vec![
                    "Journaling".to_string(),
                    "Backward compatible with ext2".to_string(),
                    "Mature and stable".to_string(),
                ],
                color: ColorScheme { primary: [0.9, 0.4, 0.3], secondary: [0.7, 0.2, 0.2] },
            },
            FsType::Ext4 => FsDetails {
                name: "ext4".to_string(),
                description: "Linux Extended File System 4".to_string(),
                platform: "Linux".to_string(),
                features: vec![
                    "Journaling".to_string(),
                    "Extents".to_string(),
                    "Delayed allocation".to_string(),
                    "Large volume support".to_string(),
                ],
                color: ColorScheme { primary: [0.8, 0.3, 0.2], secondary: [0.6, 0.2, 0.1] },
            },
            FsType::Btrfs => FsDetails {
                name: "Btrfs".to_string(),
                description: "B-Tree File System".to_string(),
                platform: "Linux".to_string(),
                features: vec![
                    "Copy-on-Write".to_string(),
                    "Snapshots".to_string(),
                    "RAID support".to_string(),
                    "Compression".to_string(),
                ],
                color: ColorScheme { primary: [0.2, 0.7, 0.5], secondary: [0.1, 0.5, 0.4] },
            },
            FsType::Xfs => FsDetails {
                name: "XFS".to_string(),
                description: "High-performance Journaling File System".to_string(),
                platform: "Linux/Unix".to_string(),
                features: vec![
                    "High performance".to_string(),
                    "Parallel I/O".to_string(),
                    "Large file support".to_string(),
                ],
                color: ColorScheme { primary: [0.3, 0.6, 0.8], secondary: [0.2, 0.4, 0.6] },
            },
            FsType::Zfs => FsDetails {
                name: "ZFS".to_string(),
                description: "Zettabyte File System".to_string(),
                platform: "Solaris/Linux/BSD".to_string(),
                features: vec![
                    "Copy-on-Write".to_string(),
                    "Data integrity".to_string(),
                    "RAID-Z".to_string(),
                    "Snapshots".to_string(),
                ],
                color: ColorScheme { primary: [0.6, 0.3, 0.8], secondary: [0.4, 0.2, 0.6] },
            },
            FsType::Apfs => FsDetails {
                name: "APFS".to_string(),
                description: "Apple File System".to_string(),
                platform: "macOS/iOS".to_string(),
                features: vec![
                    "Copy-on-Write".to_string(),
                    "Encryption".to_string(),
                    "Snapshots".to_string(),
                    "Space sharing".to_string(),
                ],
                color: ColorScheme { primary: [0.5, 0.5, 0.5], secondary: [0.3, 0.3, 0.3] },
            },
            FsType::HfsPlus => FsDetails {
                name: "HFS+".to_string(),
                description: "Mac OS Extended (Journaled)".to_string(),
                platform: "macOS".to_string(),
                features: vec![
                    "Journaling".to_string(),
                    "Unicode filenames".to_string(),
                    "Legacy macOS format".to_string(),
                ],
                color: ColorScheme { primary: [0.6, 0.6, 0.6], secondary: [0.4, 0.4, 0.4] },
            },
            FsType::Refs => FsDetails {
                name: "ReFS".to_string(),
                description: "Resilient File System".to_string(),
                platform: "Windows".to_string(),
                features: vec![
                    "Data integrity".to_string(),
                    "Storage spaces".to_string(),
                    "Modern Windows format".to_string(),
                ],
                color: ColorScheme { primary: [0.1, 0.5, 0.9], secondary: [0.0, 0.3, 0.7] },
            },
            FsType::F2fs => FsDetails {
                name: "F2FS".to_string(),
                description: "Flash-Friendly File System".to_string(),
                platform: "Linux/Android".to_string(),
                features: vec![
                    "Flash-optimized".to_string(),
                    "Wear leveling".to_string(),
                    "Mobile devices".to_string(),
                ],
                color: ColorScheme { primary: [0.4, 0.7, 0.4], secondary: [0.2, 0.5, 0.2] },
            },
            FsType::Squashfs => FsDetails {
                name: "SquashFS".to_string(),
                description: "Compressed Read-only File System".to_string(),
                platform: "Linux/Embedded".to_string(),
                features: vec![
                    "Read-only".to_string(),
                    "High compression".to_string(),
                    "Live systems".to_string(),
                ],
                color: ColorScheme { primary: [0.7, 0.5, 0.3], secondary: [0.5, 0.3, 0.1] },
            },
            FsType::Udf => FsDetails {
                name: "UDF".to_string(),
                description: "Universal Disk Format".to_string(),
                platform: "Cross-platform".to_string(),
                features: vec![
                    "Optical media".to_string(),
                    "DVD/Blu-ray support".to_string(),
                    "Packet writing".to_string(),
                ],
                color: ColorScheme { primary: [0.5, 0.6, 0.7], secondary: [0.3, 0.4, 0.5] },
            },
            FsType::Iso9660 => FsDetails {
                name: "ISO9660".to_string(),
                description: "CD-ROM File System Standard".to_string(),
                platform: "Cross-platform".to_string(),
                features: vec![
                    "CD-ROM standard".to_string(),
                    "Universal compatibility".to_string(),
                    "Read-only".to_string(),
                ],
                color: ColorScheme { primary: [0.6, 0.7, 0.8], secondary: [0.4, 0.5, 0.6] },
            },
            FsType::Cramfs => FsDetails {
                name: "CRAMFS".to_string(),
                description: "Compressed ROM File System".to_string(),
                platform: "Linux/Embedded".to_string(),
                features: vec![
                    "Read-only".to_string(),
                    "Compressed".to_string(),
                    "Embedded systems".to_string(),
                ],
                color: ColorScheme { primary: [0.7, 0.4, 0.4], secondary: [0.5, 0.2, 0.2] },
            },
            FsType::Minix => FsDetails {
                name: "Minix".to_string(),
                description: "Minix File System".to_string(),
                platform: "Minix/Linux".to_string(),
                features: vec![
                    "Educational".to_string(),
                    "Simple design".to_string(),
                    "Legacy system".to_string(),
                ],
                color: ColorScheme { primary: [0.8, 0.6, 0.2], secondary: [0.6, 0.4, 0.1] },
            },
            FsType::Jfs => FsDetails {
                name: "JFS".to_string(),
                description: "Journaled File System".to_string(),
                platform: "Linux/AIX".to_string(),
                features: vec![
                    "Journaling".to_string(),
                    "Fast recovery".to_string(),
                    "Low CPU usage".to_string(),
                ],
                color: ColorScheme { primary: [0.4, 0.5, 0.7], secondary: [0.2, 0.3, 0.5] },
            },
            FsType::Reiserfs => FsDetails {
                name: "ReiserFS".to_string(),
                description: "Reiser File System".to_string(),
                platform: "Linux".to_string(),
                features: vec![
                    "B+ tree indexing".to_string(),
                    "Small file optimization".to_string(),
                    "Journaling".to_string(),
                ],
                color: ColorScheme { primary: [0.5, 0.4, 0.6], secondary: [0.3, 0.2, 0.4] },
            },
            FsType::Unknown => FsDetails {
                name: "Unknown".to_string(),
                description: "Unrecognized file system".to_string(),
                platform: "Unknown".to_string(),
                features: vec!["Signature not found".to_string()],
                color: ColorScheme { primary: [0.5, 0.5, 0.5], secondary: [0.3, 0.3, 0.3] },
            },
        }
    }
    
    fn draw_header(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(20.0);
            
            // Title with gradient effect
            ui.heading(egui::RichText::new("🔍 OmniFS")
                .size(36.0)
                .strong()
                .color(if self.dark_mode { 
                    egui::Color32::from_rgb(100, 200, 255) 
                } else { 
                    egui::Color32::from_rgb(0, 100, 200) 
                }));
            
            ui.label(egui::RichText::new("Universal File System Detection Tool")
                .size(14.0)
                .color(if self.dark_mode { 
                    egui::Color32::GRAY 
                } else { 
                    egui::Color32::DARK_GRAY 
                }));
            
            ui.add_space(10.0);
            
            // Dark mode toggle
            ui.horizontal(|ui| {
                ui.label("Dark Mode:");
                ui.checkbox(&mut self.dark_mode, "");
                
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("🔄 Reset").clicked() {
                        *self = Self::default();
                    }
                });
            });
        });
        
        ui.separator();
    }
    
    fn draw_input_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label("📁 Device Path:");
                let text_edit = egui::TextEdit::singleline(&mut self.device_path)
                    .hint_text("e.g., /dev/sda1 or \\\\.\\C:")
                    .desired_width(300.0);
                ui.add(text_edit);
                
                let button_enabled = !self.scanning && !self.device_path.is_empty();
                let scan_btn = ui.add_enabled(button_enabled, egui::Button::new(
                    egui::RichText::new("🔎 Scan").size(16.0).strong()
                ).min_size(egui::vec2(100.0, 30.0)));
                
                if scan_btn.clicked() {
                    self.scan_device();
                }
                
                if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.scan_device();
                }
            });
            
            if let Some(ref error) = self.error_message {
                ui.add_space(5.0);
                ui.colored_label(egui::Color32::RED, format!("⚠️ {}", error));
            }
        });
    }
    
    fn draw_result_section(&mut self, ui: &mut egui::Ui) {
        if self.scanning {
            ui.vertical_centered(|ui| {
                ui.add_space(20.0);
                ui.spinner();
                ui.label("Scanning device...");
            });
            return;
        }
        
        if let Some(ref result) = self.scan_result {
            ui.add_space(10.0);
            
            // Result card
            egui::Frame::none()
                .rounding(egui::Rounding::same(10.0))
                .fill(if self.dark_mode { 
                    egui::Color32::from_gray(30) 
                } else { 
                    egui::Color32::from_gray(240) 
                })
                .inner_margin(15.0)
                .show(ui, |ui| {
                    // File system type badge
                    ui.horizontal(|ui| {
                        let fs_color = egui::Color32::from_rgb(
                            (result.details.color.primary[0] * 255.0) as u8,
                            (result.details.color.primary[1] * 255.0) as u8,
                            (result.details.color.primary[2] * 255.0) as u8,
                        );
                        
                        ui.label(egui::RichText::new(format!("📀 {}", result.details.name))
                            .size(24.0)
                            .strong()
                            .color(fs_color));
                        
                        if result.confidence > 0.9 {
                            ui.label(egui::RichText::new("✓ Detected")
                                .size(14.0)
                                .color(egui::Color32::GREEN));
                        }
                    });
                    
                    ui.add_space(10.0);
                    
                    // Description
                    ui.label(egui::RichText::new(&result.details.description)
                        .size(16.0));
                    
                    ui.label(egui::RichText::new(format!("Platform: {}", result.details.platform))
                        .size(12.0)
                        .color(if self.dark_mode { 
                            egui::Color32::GRAY 
                        } else { 
                            egui::Color32::DARK_GRAY 
                        }));
                    
                    ui.add_space(10.0);
                    
                    // Features
                    ui.collapsing("✨ Features", |ui| {
                        for feature in &result.details.features {
                            ui.label(format!("• {}", feature));
                        }
                    });
                    
                    ui.add_space(5.0);
                    
                    // Technical info
                    ui.collapsing("📊 Technical Details", |ui| {
                        ui.label(format!("Bytes analyzed: {}", result.bytes_read));
                        ui.label(format!("Confidence: {:.0}%", result.confidence * 100.0));
                    });
                });
            
            self.show_details = true;
        } else if self.detected_fs.is_some() && self.scan_result.is_none() {
            ui.add_space(10.0);
            ui.colored_label(egui::Color32::YELLOW, "⚠️ File system detected but parsing failed");
        }
    }
    
    fn draw_history_section(&mut self, ui: &mut egui::Ui) {
        if self.recent_scans.is_empty() {
            return;
        }
        
        ui.add_space(15.0);
        
        ui.collapsing("📜 Recent Scans", |ui| {
            for item in self.recent_scans.iter().rev() {
                ui.horizontal(|ui| {
                    let fs_icon = match item.fs_type {
                        FsType::Ntfs | FsType::Refs => "🪟",
                        FsType::Ext2 | FsType::Ext3 | FsType::Ext4 | FsType::Btrfs | FsType::Xfs => "🐧",
                        FsType::Apfs | FsType::HfsPlus => "🍎",
                        _ => "💾",
                    };
                    
                    if ui.button(format!("{} {} - {}", fs_icon, item.path, item.fs_type)).clicked() {
                        self.device_path = item.path.clone();
                        self.scan_device();
                    }
                });
            }
        });
    }
    
    fn draw_supported_formats(&self, ui: &mut egui::Ui) {
        ui.add_space(15.0);
        
        ui.collapsing("📚 Supported File Systems", |ui| {
            ui.horizontal_wrapped(|ui| {
                let all_formats = vec![
                    (FsType::Ntfs, "🪟"),
                    (FsType::Fat32, "💾"),
                    (FsType::Exfat, "💾"),
                    (FsType::Ext2, "🐧"),
                    (FsType::Ext3, "🐧"),
                    (FsType::Ext4, "🐧"),
                    (FsType::Btrfs, "🐧"),
                    (FsType::Xfs, "🐧"),
                    (FsType::Zfs, "☀️"),
                    (FsType::Apfs, "🍎"),
                    (FsType::HfsPlus, "🍎"),
                    (FsType::Refs, "🪟"),
                    (FsType::F2fs, "📱"),
                    (FsType::Squashfs, "📦"),
                    (FsType::Udf, "💿"),
                    (FsType::Iso9660, "💿"),
                    (FsType::Cramfs, "📦"),
                    (FsType::Minix, "📚"),
                    (FsType::Jfs, "📝"),
                    (FsType::Reiserfs, "🌲"),
                ];
                
                for (fs_type, icon) in all_formats {
                    ui.label(format!("{} {}", icon, fs_type));
                }
            });
        });
    }
}

impl eframe::App for OmniFsApp {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, eframe::APP_KEY, self);
    }
    
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Request repaint if scanning
        if self.scanning {
            ctx.request_repaint();
        }
        
        // Apply dark/light mode
        if self.dark_mode {
            ctx.set_visuals(egui::Visuals::dark());
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }
        
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.draw_header(ui);
                ui.add_space(15.0);
                self.draw_input_section(ui);
                self.draw_result_section(ui);
                self.draw_history_section(ui);
                self.draw_supported_formats(ui);
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([800.0, 600.0])
            .with_min_inner_size([600.0, 400.0]),
        ..Default::default()
    };
    
    eframe::run_native(
        "OmniFS - Universal File System Detector",
        options,
        Box::new(|cc| Ok(Box::new(OmniFsApp::new(cc)))),
    )
}
