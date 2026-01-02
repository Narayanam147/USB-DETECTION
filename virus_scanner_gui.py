"""
Virus & Malware Detection System - GUI Version
===============================================
A user-friendly graphical interface for virus scanning.

Features:
- Drag & drop file/folder scanning
- Real-time USB monitoring
- Visual threat dashboard
- Detailed scan reports

Author: Security Tool
Date: 2026
"""

import os
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from datetime import datetime
import queue

# Import the core scanner
from virus_scanner import (
    MalwareSignatures, FileAnalyzer, SystemScanner, 
    USBMonitor, ReportGenerator, YARA_AVAILABLE, WIN32_AVAILABLE
)

# Import mobile app analyzer
try:
    from mobile_app_analyzer import MobileAppAnalyzer
    MOBILE_ANALYZER_AVAILABLE = True
except ImportError:
    MOBILE_ANALYZER_AVAILABLE = False


class ModernStyle:
    """Modern dark theme colors"""
    BG_DARK = "#1a1a2e"
    BG_MEDIUM = "#16213e"
    BG_LIGHT = "#0f3460"
    ACCENT = "#e94560"
    ACCENT_HOVER = "#ff6b6b"
    TEXT_PRIMARY = "#ffffff"
    TEXT_SECONDARY = "#888888"
    SUCCESS = "#4cd137"
    WARNING = "#f5a623"
    DANGER = "#e94560"
    INFO = "#00a8ff"


class VirusScannerGUI:
    """Main GUI Application"""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🛡️ Virus & Malware Detection System")
        self.root.geometry("1000x700")
        self.root.minsize(800, 600)
        self.root.configure(bg=ModernStyle.BG_DARK)
        
        # Initialize core components
        self.signatures = MalwareSignatures()
        self.file_analyzer = FileAnalyzer(self.signatures)
        self.scanner = SystemScanner(self.file_analyzer)
        self.report_generator = ReportGenerator()
        self.usb_monitor = None
        
        # Queue for thread-safe GUI updates
        self.update_queue = queue.Queue()
        
        # Scanning state
        self.is_scanning = False
        self.scan_results = []
        
        # Build UI
        self._setup_styles()
        self._create_header()
        self._create_main_content()
        self._create_status_bar()
        
        # Start queue processor
        self._process_queue()
        
        # Handle window close
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
    
    def _setup_styles(self):
        """Configure ttk styles"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure dark theme
        style.configure("Dark.TFrame", background=ModernStyle.BG_DARK)
        style.configure("Medium.TFrame", background=ModernStyle.BG_MEDIUM)
        style.configure("Light.TFrame", background=ModernStyle.BG_LIGHT)
        
        style.configure("Title.TLabel", 
                       background=ModernStyle.BG_DARK,
                       foreground=ModernStyle.TEXT_PRIMARY,
                       font=('Segoe UI', 24, 'bold'))
        
        style.configure("Header.TLabel",
                       background=ModernStyle.BG_DARK,
                       foreground=ModernStyle.TEXT_PRIMARY,
                       font=('Segoe UI', 14, 'bold'))
        
        style.configure("Info.TLabel",
                       background=ModernStyle.BG_DARK,
                       foreground=ModernStyle.TEXT_SECONDARY,
                       font=('Segoe UI', 10))
        
        style.configure("Accent.TButton",
                       background=ModernStyle.ACCENT,
                       foreground=ModernStyle.TEXT_PRIMARY,
                       font=('Segoe UI', 11, 'bold'),
                       padding=(20, 10))
        
        style.map("Accent.TButton",
                 background=[('active', ModernStyle.ACCENT_HOVER)])
        
        # Progress bar
        style.configure("Accent.Horizontal.TProgressbar",
                       troughcolor=ModernStyle.BG_LIGHT,
                       background=ModernStyle.ACCENT)
    
    def _create_header(self):
        """Create header section"""
        header_frame = tk.Frame(self.root, bg=ModernStyle.BG_MEDIUM, height=80)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        # Logo and title
        title_frame = tk.Frame(header_frame, bg=ModernStyle.BG_MEDIUM)
        title_frame.pack(side=tk.LEFT, padx=20, pady=15)
        
        tk.Label(title_frame, text="🛡️", font=('Segoe UI', 28),
                bg=ModernStyle.BG_MEDIUM, fg=ModernStyle.ACCENT).pack(side=tk.LEFT)
        
        tk.Label(title_frame, text="Virus & Malware Scanner",
                font=('Segoe UI', 18, 'bold'),
                bg=ModernStyle.BG_MEDIUM, fg=ModernStyle.TEXT_PRIMARY).pack(side=tk.LEFT, padx=10)
        
        # Status indicators
        status_frame = tk.Frame(header_frame, bg=ModernStyle.BG_MEDIUM)
        status_frame.pack(side=tk.RIGHT, padx=20, pady=15)
        
        # YARA status
        yara_status = "✅ YARA" if YARA_AVAILABLE else "❌ YARA"
        tk.Label(status_frame, text=yara_status, font=('Segoe UI', 9),
                bg=ModernStyle.BG_MEDIUM, 
                fg=ModernStyle.SUCCESS if YARA_AVAILABLE else ModernStyle.DANGER).pack(side=tk.LEFT, padx=5)
        
        # USB monitoring status
        self.usb_status_label = tk.Label(status_frame, text="⚪ USB Monitor: Off",
                                         font=('Segoe UI', 9),
                                         bg=ModernStyle.BG_MEDIUM,
                                         fg=ModernStyle.TEXT_SECONDARY)
        self.usb_status_label.pack(side=tk.LEFT, padx=10)
    
    def _create_main_content(self):
        """Create main content area"""
        main_frame = tk.Frame(self.root, bg=ModernStyle.BG_DARK)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Left panel - Actions
        left_panel = tk.Frame(main_frame, bg=ModernStyle.BG_DARK, width=300)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        self._create_action_buttons(left_panel)
        self._create_stats_panel(left_panel)
        
        # Right panel - Results
        right_panel = tk.Frame(main_frame, bg=ModernStyle.BG_MEDIUM)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        self._create_results_panel(right_panel)
    
    def _create_action_buttons(self, parent):
        """Create action buttons"""
        actions_frame = tk.LabelFrame(parent, text="  📂 Scan Actions  ",
                                      bg=ModernStyle.BG_MEDIUM,
                                      fg=ModernStyle.TEXT_PRIMARY,
                                      font=('Segoe UI', 11, 'bold'),
                                      relief=tk.FLAT)
        actions_frame.pack(fill=tk.X, pady=(0, 10))
        
        buttons = [
            ("📄 Scan File", self._scan_file, ModernStyle.ACCENT),
            ("📁 Scan Folder", self._scan_folder, ModernStyle.ACCENT),
            ("💾 Scan USB Drive", self._scan_usb, ModernStyle.INFO),
            ("🔄 Start USB Monitor", self._toggle_usb_monitor, ModernStyle.SUCCESS),
            ("🗑️ Clear Results", self._clear_results, ModernStyle.TEXT_SECONDARY),
        ]
        
        for text, command, color in buttons:
            btn = tk.Button(actions_frame, text=text, command=command,
                           bg=color, fg=ModernStyle.TEXT_PRIMARY,
                           font=('Segoe UI', 10, 'bold'),
                           relief=tk.FLAT, cursor='hand2',
                           activebackground=ModernStyle.ACCENT_HOVER,
                           activeforeground=ModernStyle.TEXT_PRIMARY,
                           width=25, height=2)
            btn.pack(padx=15, pady=5)
            
            # Hover effects
            btn.bind('<Enter>', lambda e, b=btn, c=ModernStyle.ACCENT_HOVER: b.configure(bg=c))
            btn.bind('<Leave>', lambda e, b=btn, c=color: b.configure(bg=c))
        
        # Mobile App Section
        mobile_frame = tk.LabelFrame(parent, text="  📱 Mobile App Scan  ",
                                     bg=ModernStyle.BG_MEDIUM,
                                     fg=ModernStyle.TEXT_PRIMARY,
                                     font=('Segoe UI', 11, 'bold'),
                                     relief=tk.FLAT)
        mobile_frame.pack(fill=tk.X, pady=(0, 10))
        
        mobile_buttons = [
            ("📱 Scan Android APK", self._scan_apk, "#4CAF50"),
            ("🍎 Scan iOS IPA", self._scan_ipa, "#007AFF"),
            ("🔒 Detect VPN", self._scan_vpn, "#9C27B0"),
        ]
        
        for text, command, color in mobile_buttons:
            btn = tk.Button(mobile_frame, text=text, command=command,
                           bg=color, fg=ModernStyle.TEXT_PRIMARY,
                           font=('Segoe UI', 10, 'bold'),
                           relief=tk.FLAT, cursor='hand2',
                           activebackground=ModernStyle.ACCENT_HOVER,
                           activeforeground=ModernStyle.TEXT_PRIMARY,
                           width=25, height=2)
            btn.pack(padx=15, pady=5)
            btn.bind('<Enter>', lambda e, b=btn, c=ModernStyle.ACCENT_HOVER: b.configure(bg=c))
            btn.bind('<Leave>', lambda e, b=btn, c=color: b.configure(bg=c))
        
        # Stop button (initially hidden)
        self.stop_btn = tk.Button(actions_frame, text="⏹️ Stop Scan",
                                  command=self._stop_scan,
                                  bg=ModernStyle.DANGER, fg=ModernStyle.TEXT_PRIMARY,
                                  font=('Segoe UI', 10, 'bold'),
                                  relief=tk.FLAT, cursor='hand2',
                                  width=25, height=2)
    
    def _create_stats_panel(self, parent):
        """Create statistics panel"""
        stats_frame = tk.LabelFrame(parent, text="  📊 Scan Statistics  ",
                                    bg=ModernStyle.BG_MEDIUM,
                                    fg=ModernStyle.TEXT_PRIMARY,
                                    font=('Segoe UI', 11, 'bold'),
                                    relief=tk.FLAT)
        stats_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Stats labels
        self.stats_labels = {}
        stats = [
            ("files_scanned", "Files Scanned:", "0"),
            ("threats_found", "Threats Found:", "0"),
            ("critical", "🔴 Critical:", "0"),
            ("high", "🟠 High:", "0"),
            ("medium", "🟡 Medium:", "0"),
            ("low", "🟢 Low:", "0"),
        ]
        
        for key, label, default in stats:
            row = tk.Frame(stats_frame, bg=ModernStyle.BG_MEDIUM)
            row.pack(fill=tk.X, padx=15, pady=5)
            
            tk.Label(row, text=label, bg=ModernStyle.BG_MEDIUM,
                    fg=ModernStyle.TEXT_SECONDARY,
                    font=('Segoe UI', 10)).pack(side=tk.LEFT)
            
            self.stats_labels[key] = tk.Label(row, text=default,
                                              bg=ModernStyle.BG_MEDIUM,
                                              fg=ModernStyle.TEXT_PRIMARY,
                                              font=('Segoe UI', 10, 'bold'))
            self.stats_labels[key].pack(side=tk.RIGHT)
        
        # Progress bar
        progress_frame = tk.Frame(stats_frame, bg=ModernStyle.BG_MEDIUM)
        progress_frame.pack(fill=tk.X, padx=15, pady=10)
        
        self.progress_label = tk.Label(progress_frame, text="Ready",
                                       bg=ModernStyle.BG_MEDIUM,
                                       fg=ModernStyle.TEXT_SECONDARY,
                                       font=('Segoe UI', 9))
        self.progress_label.pack(fill=tk.X)
        
        self.progress_bar = ttk.Progressbar(progress_frame, mode='determinate',
                                            style="Accent.Horizontal.TProgressbar")
        self.progress_bar.pack(fill=tk.X, pady=5)
    
    def _create_results_panel(self, parent):
        """Create results panel"""
        # Results header
        header = tk.Frame(parent, bg=ModernStyle.BG_MEDIUM)
        header.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(header, text="📋 Scan Results",
                bg=ModernStyle.BG_MEDIUM, fg=ModernStyle.TEXT_PRIMARY,
                font=('Segoe UI', 12, 'bold')).pack(side=tk.LEFT)
        
        # Export button
        export_btn = tk.Button(header, text="📤 Export Report",
                              command=self._export_report,
                              bg=ModernStyle.BG_LIGHT, fg=ModernStyle.TEXT_PRIMARY,
                              font=('Segoe UI', 9), relief=tk.FLAT, cursor='hand2')
        export_btn.pack(side=tk.RIGHT)
        
        # Results treeview
        tree_frame = tk.Frame(parent, bg=ModernStyle.BG_DARK)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        
        # Configure treeview
        columns = ('risk', 'file', 'path', 'score', 'findings')
        self.results_tree = ttk.Treeview(tree_frame, columns=columns, show='headings',
                                         style="Custom.Treeview")
        
        # Column headings
        self.results_tree.heading('risk', text='Risk')
        self.results_tree.heading('file', text='File Name')
        self.results_tree.heading('path', text='Path')
        self.results_tree.heading('score', text='Score')
        self.results_tree.heading('findings', text='Findings')
        
        # Column widths
        self.results_tree.column('risk', width=60, anchor='center')
        self.results_tree.column('file', width=150)
        self.results_tree.column('path', width=250)
        self.results_tree.column('score', width=60, anchor='center')
        self.results_tree.column('findings', width=200)
        
        # Scrollbars
        yscroll = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, 
                                command=self.results_tree.yview)
        xscroll = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL,
                                command=self.results_tree.xview)
        self.results_tree.configure(yscrollcommand=yscroll.set,
                                    xscrollcommand=xscroll.set)
        
        # Pack
        self.results_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Double-click to show details
        self.results_tree.bind('<Double-1>', self._show_details)
        
        # Style the treeview
        style = ttk.Style()
        style.configure("Custom.Treeview",
                       background=ModernStyle.BG_DARK,
                       foreground=ModernStyle.TEXT_PRIMARY,
                       fieldbackground=ModernStyle.BG_DARK,
                       font=('Segoe UI', 9))
        style.configure("Custom.Treeview.Heading",
                       background=ModernStyle.BG_LIGHT,
                       foreground=ModernStyle.TEXT_PRIMARY,
                       font=('Segoe UI', 9, 'bold'))
        style.map("Custom.Treeview",
                 background=[('selected', ModernStyle.ACCENT)])
    
    def _create_status_bar(self):
        """Create status bar"""
        status_frame = tk.Frame(self.root, bg=ModernStyle.BG_LIGHT, height=30)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        status_frame.pack_propagate(False)
        
        self.status_label = tk.Label(status_frame, text="Ready - Select an action to begin",
                                     bg=ModernStyle.BG_LIGHT,
                                     fg=ModernStyle.TEXT_SECONDARY,
                                     font=('Segoe UI', 9))
        self.status_label.pack(side=tk.LEFT, padx=10, pady=5)
        
        # Current time
        self.time_label = tk.Label(status_frame, text="",
                                   bg=ModernStyle.BG_LIGHT,
                                   fg=ModernStyle.TEXT_SECONDARY,
                                   font=('Segoe UI', 9))
        self.time_label.pack(side=tk.RIGHT, padx=10, pady=5)
        self._update_time()
    
    def _update_time(self):
        """Update time display"""
        self.time_label.config(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self.root.after(1000, self._update_time)
    
    def _scan_file(self):
        """Open file dialog and scan selected file"""
        file_path = filedialog.askopenfilename(
            title="Select File to Scan",
            filetypes=[("All Files", "*.*"), ("Executables", "*.exe"),
                      ("Scripts", "*.py;*.js;*.vbs;*.bat")]
        )
        if file_path:
            self._start_scan([file_path], "file")
    
    def _scan_folder(self):
        """Open folder dialog and scan selected folder"""
        folder_path = filedialog.askdirectory(title="Select Folder to Scan")
        if folder_path:
            self._start_scan([folder_path], "folder")
    
    def _scan_usb(self):
        """Scan USB drives"""
        # Get removable drives
        drives = []
        for letter in 'DEFGHIJKLMNOPQRSTUVWXYZ':
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                drives.append(drive)
        
        if not drives:
            messagebox.showinfo("No USB", "No USB drives detected!")
            return
        
        # Show drive selection dialog
        dialog = tk.Toplevel(self.root)
        dialog.title("Select USB Drive")
        dialog.geometry("300x200")
        dialog.configure(bg=ModernStyle.BG_MEDIUM)
        dialog.transient(self.root)
        dialog.grab_set()
        
        tk.Label(dialog, text="Select drive to scan:",
                bg=ModernStyle.BG_MEDIUM, fg=ModernStyle.TEXT_PRIMARY,
                font=('Segoe UI', 11)).pack(pady=10)
        
        selected_drive = tk.StringVar()
        for drive in drives:
            tk.Radiobutton(dialog, text=drive, variable=selected_drive, value=drive,
                          bg=ModernStyle.BG_MEDIUM, fg=ModernStyle.TEXT_PRIMARY,
                          selectcolor=ModernStyle.BG_LIGHT,
                          activebackground=ModernStyle.BG_MEDIUM,
                          activeforeground=ModernStyle.ACCENT).pack(anchor='w', padx=20)
        
        def scan_selected():
            if selected_drive.get():
                dialog.destroy()
                self._start_scan([selected_drive.get()], "folder")
        
        tk.Button(dialog, text="Scan", command=scan_selected,
                 bg=ModernStyle.ACCENT, fg=ModernStyle.TEXT_PRIMARY,
                 font=('Segoe UI', 10, 'bold'), relief=tk.FLAT).pack(pady=20)
    
    def _scan_apk(self):
        """Scan Android APK file"""
        if not MOBILE_ANALYZER_AVAILABLE:
            messagebox.showerror("Error", "Mobile app analyzer not available!")
            return
        
        file_path = filedialog.askopenfilename(
            title="Select Android APK File",
            filetypes=[("Android APK", "*.apk"), ("All Files", "*.*")]
        )
        if file_path:
            self._scan_mobile_app(file_path)
    
    def _scan_ipa(self):
        """Scan iOS IPA file"""
        if not MOBILE_ANALYZER_AVAILABLE:
            messagebox.showerror("Error", "Mobile app analyzer not available!")
            return
        
        file_path = filedialog.askopenfilename(
            title="Select iOS IPA File",
            filetypes=[("iOS IPA", "*.ipa"), ("All Files", "*.*")]
        )
        if file_path:
            self._scan_mobile_app(file_path)
    
    def _scan_mobile_app(self, file_path: str):
        """Scan a mobile app and display results"""
        self._update_status(f"Scanning mobile app: {os.path.basename(file_path)}")
        
        def scan_thread():
            try:
                analyzer = MobileAppAnalyzer()
                result = analyzer.analyze_mobile_app(file_path)
                self.update_queue.put(('mobile_result', result))
            except Exception as e:
                self.update_queue.put(('error', str(e)))
        
        thread = threading.Thread(target=scan_thread, daemon=True)
        thread.start()
    
    def _scan_vpn(self):
        """Scan system for VPN software"""
        self._update_status("Scanning for VPN software...")
        self.log_text.delete(1.0, tk.END)
        self.log_text.insert(tk.END, "🔒 VPN SOFTWARE DETECTION SCAN\n")
        self.log_text.insert(tk.END, "="*50 + "\n\n")
        
        def vpn_scan_thread():
            vpn_found = []
            
            # VPN installation paths
            vpn_paths = [
                os.path.expandvars(r'%ProgramFiles%'),
                os.path.expandvars(r'%ProgramFiles(x86)%'),
                os.path.expandvars(r'%LOCALAPPDATA%'),
                os.path.expandvars(r'%APPDATA%'),
            ]
            
            vpn_folders = [
                'NordVPN', 'ExpressVPN', 'Surfshark', 'CyberGhost',
                'Private Internet Access', 'ProtonVPN', 'TunnelBear',
                'Windscribe', 'Hotspot Shield', 'Mullvad VPN', 'IVPN',
                'WireGuard', 'OpenVPN', 'SoftEther VPN', 'OpenVPN Connect',
                'Psiphon', 'Ultrasurf', 'ZeroTier', 'Tailscale', 'Cloudflare WARP',
                'Cisco AnyConnect', 'GlobalProtect', 'FortiClient', 'Pulse Secure',
            ]
            
            self.update_queue.put(('log', "[*] Scanning for VPN installations...\n"))
            
            for base_path in vpn_paths:
                if not os.path.exists(base_path):
                    continue
                try:
                    for folder in os.listdir(base_path):
                        folder_lower = folder.lower()
                        for vpn in vpn_folders:
                            if vpn.lower() in folder_lower:
                                vpn_found.append({
                                    'name': vpn,
                                    'path': os.path.join(base_path, folder),
                                    'type': 'installation'
                                })
                except:
                    continue
            
            # Check running processes
            self.update_queue.put(('log', "[*] Checking running processes...\n"))
            try:
                import subprocess
                from virus_scanner import MalwareSignatures
                result = subprocess.run(['tasklist', '/FO', 'CSV'], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
                processes = result.stdout.lower()
                
                for vpn_exe in MalwareSignatures.VPN_EXECUTABLES:
                    if vpn_exe.lower() in processes:
                        vpn_found.append({
                            'name': vpn_exe.replace('.exe', '').title(),
                            'path': 'Running Process',
                            'type': 'process'
                        })
            except:
                pass
            
            # Check network adapters
            self.update_queue.put(('log', "[*] Checking network adapters...\n"))
            try:
                import subprocess
                result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
                output = result.stdout.lower()
                
                vpn_keywords = ['tap-', 'tun', 'wireguard', 'wintun']
                for keyword in vpn_keywords:
                    if keyword in output:
                        vpn_found.append({
                            'name': f'VPN Adapter ({keyword.upper()})',
                            'path': 'Network Adapter',
                            'type': 'adapter'
                        })
            except:
                pass
            
            self.update_queue.put(('vpn_result', vpn_found))
        
        thread = threading.Thread(target=vpn_scan_thread, daemon=True)
        thread.start()
    
    def _toggle_usb_monitor(self):
        """Toggle USB monitoring"""
        if self.usb_monitor and self.usb_monitor.monitoring:
            # Stop monitoring
            self.usb_monitor.stop_monitoring()
            self.usb_monitor = None
            self.usb_status_label.config(text="⚪ USB Monitor: Off",
                                         fg=ModernStyle.TEXT_SECONDARY)
            self._update_status("USB monitoring stopped")
        else:
            # Start monitoring
            self.usb_monitor = USBMonitor(
                self.scanner,
                on_usb_detected=self._on_usb_detected,
                on_scan_complete=self._on_usb_scan_complete
            )
            self.usb_monitor.start_monitoring()
            self.usb_status_label.config(text="🟢 USB Monitor: Active",
                                         fg=ModernStyle.SUCCESS)
            self._update_status("USB monitoring active - Insert a USB device to auto-scan")
    
    def _on_usb_detected(self, drive: str):
        """Callback when USB is detected"""
        self.update_queue.put(('usb_detected', drive))
    
    def _on_usb_scan_complete(self, drive: str, results: list):
        """Callback when USB scan completes"""
        self.update_queue.put(('usb_complete', (drive, results)))
    
    def _start_scan(self, targets: list, scan_type: str):
        """Start scanning in a separate thread"""
        if self.is_scanning:
            messagebox.showwarning("Scan in Progress", "A scan is already in progress!")
            return
        
        self.is_scanning = True
        self.scan_results = []
        self.stop_btn.pack(padx=15, pady=5)
        
        def scan_thread():
            try:
                for target in targets:
                    if not self.is_scanning:
                        break
                    
                    if os.path.isfile(target):
                        result = self.scanner.scan_file(target)
                        if result['risk_score'] > 0:
                            self.scan_results.append(result)
                            self.update_queue.put(('result', result))
                        self.update_queue.put(('progress', (1, target)))
                    else:
                        for root, dirs, files in os.walk(target):
                            if not self.is_scanning:
                                break
                            
                            # Skip system directories
                            dirs[:] = [d for d in dirs if d not in [
                                'Windows', '$Recycle.Bin', 'System Volume Information'
                            ]]
                            
                            for file in files:
                                if not self.is_scanning:
                                    break
                                
                                file_path = os.path.join(root, file)
                                try:
                                    result = self.scanner.scan_file(file_path)
                                    if result['risk_score'] > 0:
                                        self.scan_results.append(result)
                                        self.update_queue.put(('result', result))
                                    self.update_queue.put(('progress', (1, file_path)))
                                except:
                                    pass
                
                self.update_queue.put(('complete', None))
            except Exception as e:
                self.update_queue.put(('error', str(e)))
        
        thread = threading.Thread(target=scan_thread, daemon=True)
        thread.start()
    
    def _stop_scan(self):
        """Stop current scan"""
        self.is_scanning = False
        self.scanner.stop_scan()
        self.stop_btn.pack_forget()
        self._update_status("Scan stopped by user")
    
    def _clear_results(self):
        """Clear scan results"""
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.scan_results = []
        self._update_stats()
        self._update_status("Results cleared")
    
    def _process_queue(self):
        """Process updates from background threads"""
        try:
            while True:
                msg_type, data = self.update_queue.get_nowait()
                
                if msg_type == 'result':
                    self._add_result(data)
                elif msg_type == 'progress':
                    count, file = data
                    self._update_status(f"Scanning: {os.path.basename(file)}")
                    self._update_stats()
                elif msg_type == 'complete':
                    self.is_scanning = False
                    self.stop_btn.pack_forget()
                    self._update_status(f"Scan complete - {len(self.scan_results)} findings")
                    if self.scan_results:
                        self.report_generator.generate_report(
                            self.scan_results, "Multiple targets")
                elif msg_type == 'error':
                    self.is_scanning = False
                    self.stop_btn.pack_forget()
                    messagebox.showerror("Error", f"Scan error: {data}")
                elif msg_type == 'usb_detected':
                    self._update_status(f"USB detected: {data} - Scanning...")
                elif msg_type == 'usb_complete':
                    drive, results = data
                    self.scan_results.extend(results)
                    for r in results:
                        self._add_result(r)
                    self._update_status(f"USB scan complete: {drive}")
                elif msg_type == 'mobile_result':
                    self._show_mobile_result(data)
                elif msg_type == 'vpn_result':
                    self._show_vpn_result(data)
                elif msg_type == 'log':
                    self.log_text.insert(tk.END, data)
                    self.log_text.see(tk.END)
                
        except queue.Empty:
            pass
        
        self.root.after(100, self._process_queue)
    
    def _show_mobile_result(self, result: dict):
        """Show mobile app scan result in a popup window"""
        self._update_status(f"Mobile scan complete: {result.get('file_name', 'Unknown')}")
        
        # Convert to standard result format for display
        converted_result = {
            'file_path': result.get('file_path', ''),
            'file_name': result.get('file_name', ''),
            'file_size': result.get('file_size', 0),
            'risk_score': result.get('risk_score', 0),
            'risk_level': result.get('risk_level', 'clean'),
            'is_malware': result.get('is_malware', False),
            'hashes': result.get('hashes', {}),
            'findings': []
        }
        
        # Convert permission risks to findings
        for perm in result.get('permission_risks', []):
            converted_result['findings'].append({
                'type': 'permission',
                'severity': perm.get('severity', 'medium'),
                'description': f"{perm.get('permission', '').split('.')[-1]}: {perm.get('description', '')}"
            })
        
        # Convert privacy permissions (iOS)
        for perm in result.get('privacy_permissions', []):
            converted_result['findings'].append({
                'type': 'privacy',
                'severity': perm.get('severity', 'medium'),
                'description': f"{perm.get('key', '')}: {perm.get('description', '')}"
            })
        
        # Add suspicious findings
        for finding in result.get('suspicious_findings', []):
            converted_result['findings'].append(finding)
        
        self.scan_results.append(converted_result)
        self._add_result(converted_result)
        self._update_stats()
        
        # Show detailed popup
        self._show_mobile_details_popup(result)
    
    def _show_mobile_details_popup(self, result: dict):
        """Show detailed mobile app analysis popup"""
        popup = tk.Toplevel(self.root)
        popup.title(f"📱 Mobile App Analysis: {result.get('file_name', 'Unknown')}")
        popup.geometry("700x600")
        popup.configure(bg=ModernStyle.BG_MEDIUM)
        
        # Risk indicator
        risk_colors = {
            'critical': ModernStyle.DANGER,
            'high': '#ff6b35',
            'medium': ModernStyle.WARNING,
            'low': ModernStyle.SUCCESS,
            'clean': ModernStyle.INFO
        }
        risk_color = risk_colors.get(result.get('risk_level', 'clean'), ModernStyle.INFO)
        
        header = tk.Frame(popup, bg=risk_color, height=60)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        tk.Label(header, text=f"🛡️ Risk: {result.get('risk_level', 'unknown').upper()} ({result.get('risk_score', 0)}/100)",
                bg=risk_color, fg='white', font=('Segoe UI', 14, 'bold')).pack(pady=15)
        
        # Content
        text = scrolledtext.ScrolledText(popup, bg=ModernStyle.BG_DARK,
                                         fg=ModernStyle.TEXT_PRIMARY,
                                         font=('Consolas', 10),
                                         relief=tk.FLAT)
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        content = f"""
{'='*60}
MOBILE APP SECURITY ANALYSIS
{'='*60}

File: {result.get('file_name', 'Unknown')}
Type: {result.get('file_type', 'Unknown')}
Size: {result.get('file_size', 0):,} bytes

{'='*60}
HASHES
{'='*60}
MD5:    {result.get('hashes', {}).get('md5', 'N/A')}
SHA1:   {result.get('hashes', {}).get('sha1', 'N/A')}
SHA256: {result.get('hashes', {}).get('sha256', 'N/A')}
"""
        
        # Permissions
        if result.get('permission_risks'):
            content += f"\n{'='*60}\nDANGEROUS PERMISSIONS ({len(result['permission_risks'])})\n{'='*60}\n"
            for perm in result['permission_risks']:
                icon = '🔴' if perm['severity'] == 'critical' else '🟠' if perm['severity'] == 'high' else '🟡'
                content += f"\n{icon} {perm['permission'].split('.')[-1]}\n   {perm['description']}\n"
        
        # Privacy (iOS)
        if result.get('privacy_permissions'):
            content += f"\n{'='*60}\nPRIVACY PERMISSIONS ({len(result['privacy_permissions'])})\n{'='*60}\n"
            for perm in result['privacy_permissions']:
                icon = '🔴' if perm['severity'] == 'critical' else '🟠' if perm['severity'] == 'high' else '🟡'
                content += f"\n{icon} {perm['key']}\n   {perm['description']}\n"
        
        # Suspicious findings
        if result.get('suspicious_findings'):
            content += f"\n{'='*60}\nSUSPICIOUS FINDINGS ({len(result['suspicious_findings'])})\n{'='*60}\n"
            for finding in result['suspicious_findings']:
                icon = '🔴' if finding['severity'] == 'critical' else '🟠' if finding['severity'] == 'high' else '🟡'
                content += f"\n{icon} [{finding['type'].upper()}]\n   {finding['description']}\n"
        
        # Recommendations
        if result.get('recommendations'):
            content += f"\n{'='*60}\nRECOMMENDATIONS\n{'='*60}\n"
            for rec in result['recommendations']:
                content += f"\n{rec}"
        
        text.insert('1.0', content)
        text.config(state='disabled')
        
        # Save report button
        def save_report():
            report_dir = self.report_generator.output_dir
            os.makedirs(report_dir, exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            json_path = os.path.join(report_dir, f"mobile_app_report_{timestamp}.json")
            import json
            with open(json_path, 'w') as f:
                json.dump(result, f, indent=2)
            messagebox.showinfo("Saved", f"Report saved to:\n{json_path}")
        
        tk.Button(popup, text="💾 Save Report", command=save_report,
                 bg=ModernStyle.ACCENT, fg='white',
                 font=('Segoe UI', 10, 'bold'), relief=tk.FLAT).pack(pady=10)
    
    def _show_vpn_result(self, vpn_found: list):
        """Show VPN detection results"""
        self._update_status(f"VPN scan complete: {len(vpn_found)} VPN(s) found")
        
        self.log_text.insert(tk.END, "\n" + "="*50 + "\n")
        self.log_text.insert(tk.END, "VPN DETECTION RESULTS\n")
        self.log_text.insert(tk.END, "="*50 + "\n\n")
        
        if vpn_found:
            self.log_text.insert(tk.END, f"🔒 FOUND {len(vpn_found)} VPN SOFTWARE/CONNECTION(S):\n\n")
            
            seen = set()
            for vpn in vpn_found:
                key = (vpn['name'].lower(), vpn['type'])
                if key not in seen:
                    seen.add(key)
                    type_icon = {'installation': '📦', 'process': '⚙️', 'connection': '🌐', 'adapter': '🔌'}.get(vpn['type'], '•')
                    self.log_text.insert(tk.END, f"{type_icon} {vpn['name']}\n")
                    self.log_text.insert(tk.END, f"   Type: {vpn['type'].title()}\n")
                    self.log_text.insert(tk.END, f"   Path: {vpn['path']}\n\n")
        else:
            self.log_text.insert(tk.END, "✅ No VPN software detected on this system.\n")
        
        self.log_text.insert(tk.END, "\n" + "="*50 + "\n")
        self.log_text.see(tk.END)
        
        # Show popup with results
        popup = tk.Toplevel(self.root)
        popup.title("🔒 VPN Detection Results")
        popup.geometry("500x400")
        popup.configure(bg=ModernStyle.BG_MEDIUM)
        
        if vpn_found:
            header_color = "#9C27B0"  # Purple for VPN found
            header_text = f"🔒 {len(set((v['name'].lower(), v['type']) for v in vpn_found))} VPN(s) Detected"
        else:
            header_color = ModernStyle.SUCCESS
            header_text = "✅ No VPN Software Detected"
        
        header = tk.Frame(popup, bg=header_color, height=60)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        tk.Label(header, text=header_text, bg=header_color, fg='white',
                font=('Segoe UI', 14, 'bold')).pack(pady=15)
        
        text = scrolledtext.ScrolledText(popup, bg=ModernStyle.BG_DARK,
                                         fg=ModernStyle.TEXT_PRIMARY,
                                         font=('Consolas', 10), relief=tk.FLAT)
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        if vpn_found:
            seen = set()
            for vpn in vpn_found:
                key = (vpn['name'].lower(), vpn['type'])
                if key not in seen:
                    seen.add(key)
                    type_icon = {'installation': '📦', 'process': '⚙️', 'connection': '🌐', 'adapter': '🔌'}.get(vpn['type'], '•')
                    text.insert(tk.END, f"\n{type_icon} {vpn['name']}\n")
                    text.insert(tk.END, f"   Type: {vpn['type'].title()}\n")
                    text.insert(tk.END, f"   Location: {vpn['path']}\n")
        else:
            text.insert(tk.END, "\nNo VPN software, connections, or adapters were found.\n")
            text.insert(tk.END, "\nThis system appears to not have any VPN software installed.\n")
        
        text.config(state='disabled')
        tk.Button(popup, text="Close", command=popup.destroy,
                 bg=ModernStyle.ACCENT, fg='white',
                 font=('Segoe UI', 10), relief=tk.FLAT).pack(pady=10)
    
    def _add_result(self, result: dict):
        """Add a result to the treeview"""
        risk_emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢',
            'clean': '⚪'
        }
        
        findings_summary = ', '.join([f['type'] for f in result['findings'][:3]])
        if len(result['findings']) > 3:
            findings_summary += f" (+{len(result['findings'])-3} more)"
        
        self.results_tree.insert('', 0, values=(
            risk_emoji.get(result['risk_level'], '❓'),
            result['file_name'],
            result['file_path'],
            f"{result['risk_score']}/100",
            findings_summary
        ))
        
        self._update_stats()
    
    def _update_stats(self):
        """Update statistics display"""
        self.stats_labels['files_scanned'].config(
            text=str(self.scanner.files_scanned))
        self.stats_labels['threats_found'].config(
            text=str(sum(1 for r in self.scan_results if r['is_malware'])))
        self.stats_labels['critical'].config(
            text=str(sum(1 for r in self.scan_results if r['risk_level'] == 'critical')))
        self.stats_labels['high'].config(
            text=str(sum(1 for r in self.scan_results if r['risk_level'] == 'high')))
        self.stats_labels['medium'].config(
            text=str(sum(1 for r in self.scan_results if r['risk_level'] == 'medium')))
        self.stats_labels['low'].config(
            text=str(sum(1 for r in self.scan_results if r['risk_level'] == 'low')))
    
    def _update_status(self, message: str):
        """Update status bar"""
        self.status_label.config(text=message)
    
    def _show_details(self, event):
        """Show detailed information for selected item"""
        selection = self.results_tree.selection()
        if not selection:
            return
        
        item = self.results_tree.item(selection[0])
        file_path = item['values'][2]
        
        # Find the result
        result = None
        for r in self.scan_results:
            if r['file_path'] == file_path:
                result = r
                break
        
        if not result:
            return
        
        # Create details window
        details = tk.Toplevel(self.root)
        details.title(f"Details: {result['file_name']}")
        details.geometry("600x500")
        details.configure(bg=ModernStyle.BG_MEDIUM)
        
        # Content
        text = scrolledtext.ScrolledText(details, bg=ModernStyle.BG_DARK,
                                         fg=ModernStyle.TEXT_PRIMARY,
                                         font=('Consolas', 10),
                                         relief=tk.FLAT)
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Format details
        content = f"""
{'='*60}
FILE DETAILS
{'='*60}

File Name: {result['file_name']}
File Path: {result['file_path']}
File Size: {result['file_size']:,} bytes
Scan Time: {result['scan_time']}

{'='*60}
RISK ASSESSMENT
{'='*60}

Risk Level: {result['risk_level'].upper()}
Risk Score: {result['risk_score']}/100
Is Malware: {'Yes' if result['is_malware'] else 'No'}
{f"Malware Name: {result['malware_name']}" if result['malware_name'] else ''}

{'='*60}
FILE HASHES
{'='*60}

MD5:    {result['hashes'].get('md5', 'N/A')}
SHA1:   {result['hashes'].get('sha1', 'N/A')}
SHA256: {result['hashes'].get('sha256', 'N/A')}

{'='*60}
FINDINGS ({len(result['findings'])} total)
{'='*60}
"""
        for i, finding in enumerate(result['findings'], 1):
            content += f"""
{i}. [{finding['severity'].upper()}] {finding['type']}
   Description: {finding['description']}
"""
        
        text.insert('1.0', content)
        text.config(state='disabled')
    
    def _export_report(self):
        """Export current results to report"""
        if not self.scan_results:
            messagebox.showinfo("No Results", "No scan results to export!")
            return
        
        report_path = self.report_generator.generate_report(
            self.scan_results, "Multiple targets")
        
        # Open the HTML report
        html_path = report_path.replace('.txt', '.html')
        if os.path.exists(html_path):
            os.startfile(html_path)
        
        messagebox.showinfo("Report Exported", 
                           f"Report saved to:\n{self.report_generator.output_dir}")
    
    def _on_close(self):
        """Handle window close"""
        if self.usb_monitor:
            self.usb_monitor.stop_monitoring()
        self.is_scanning = False
        self.root.destroy()
    
    def run(self):
        """Start the application"""
        self.root.mainloop()


def main():
    """Main entry point"""
    app = VirusScannerGUI()
    app.run()


if __name__ == "__main__":
    main()
