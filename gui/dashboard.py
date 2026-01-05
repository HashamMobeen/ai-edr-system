"""
EDR Dashboard - Optimized GUI for performance
"""
import customtkinter as ctk
from tkinter import ttk, messagebox, filedialog
import threading
from datetime import datetime
from typing import Optional, List, Dict
import logging

logger = logging.getLogger(__name__)

# Configure CustomTkinter
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class EDRDashboard(ctk.CTk):
    """
    Optimized EDR Dashboard with reduced update frequency.
    """
    
    def __init__(self, edr_controller):
        super().__init__()
        
        self.controller = edr_controller
        self.running = True
        self._update_counter = 0
        
        # Window setup
        self.title("AI-EDR System - Endpoint Detection & Response")
        self.geometry("1400x900")
        self.minsize(1200, 800)
        
        # Configure grid
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Color scheme
        self.colors = {
            "bg_dark": "#1a1a2e",
            "bg_medium": "#16213e",
            "bg_light": "#0f3460",
            "accent": "#e94560",
            "success": "#00cc66",
            "warning": "#ffcc00",
            "danger": "#ff3333",
            "text": "#e8e8e8",
            "text_dim": "#a8a8a8"
        }
        
        self.configure(fg_color=self.colors["bg_dark"])
        
        # Create UI
        self._create_sidebar()
        self._create_main_area()
        # Track seen alerts for popup notifications
        self._seen_alert_ids = set()
        
        # Start updates with longer interval
        self._schedule_updates()
        
        self.protocol("WM_DELETE_WINDOW", self._on_close)
    
    def _create_sidebar(self):
        """Create sidebar navigation."""
        sidebar = ctk.CTkFrame(self, width=250, corner_radius=0, fg_color=self.colors["bg_medium"])
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        
        # Logo
        logo_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        logo_frame.pack(fill="x", padx=20, pady=20)
        
        ctk.CTkLabel(
            logo_frame, text="AI-EDR",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=self.colors["accent"]
        ).pack()
        
        ctk.CTkLabel(
            logo_frame, text="Endpoint Detection & Response",
            font=ctk.CTkFont(size=11),
            text_color=self.colors["text_dim"]
        ).pack()
        
        # Status
        self.status_frame = ctk.CTkFrame(sidebar, fg_color=self.colors["bg_light"], corner_radius=10)
        self.status_frame.pack(fill="x", padx=15, pady=10)
        
        self.status_label = ctk.CTkLabel(
            self.status_frame, text="* System Stopped",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.colors["warning"]
        )
        self.status_label.pack(pady=10)
        
        # Navigation
        nav_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_frame.pack(fill="x", padx=15, pady=10)
        
        nav_items = [
            ("Dashboard", self._show_dashboard),
            ("Processes", self._show_processes),
            ("Network", self._show_network),
            ("Alerts", self._show_alerts),
            ("AI Engine", self._show_ai_engine),
            ("Settings", self._show_settings),
        ]
        
        for name, command in nav_items:
            btn = ctk.CTkButton(
                nav_frame, text=f"  {name}", anchor="w",
                height=40, corner_radius=8,
                fg_color="transparent",
                hover_color=self.colors["bg_light"],
                font=ctk.CTkFont(size=14),
                command=command
            )
            btn.pack(fill="x", pady=2)
        
        # Controls
        control_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        control_frame.pack(side="bottom", fill="x", padx=15, pady=20)
        
        # Initial state: Monitoring is OFF, so show "Start Monitoring" button
        self.start_btn = ctk.CTkButton(
            control_frame, text="▶ Start Monitoring",
            height=40, corner_radius=8,
            fg_color=self.colors["success"],
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._toggle_monitoring
        )
        self.start_btn.pack(fill="x", pady=5)
        
        ctk.CTkButton(
            control_frame, text="Generate Report",
            height=40, corner_radius=8,
            fg_color=self.colors["bg_light"],
            command=self._generate_report
        ).pack(fill="x", pady=5)
    
    def _create_main_area(self):
        """Create main content area."""
        self.main_frame = ctk.CTkFrame(self, fg_color=self.colors["bg_dark"])
        self.main_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(1, weight=1)
        
        # Header
        header = ctk.CTkFrame(self.main_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        self.page_title = ctk.CTkLabel(
            header, text="Dashboard Overview",
            font=ctk.CTkFont(size=22, weight="bold")
        )
        self.page_title.pack(side="left", padx=20, pady=12)
        
        self.time_label = ctk.CTkLabel(header, text="", font=ctk.CTkFont(size=11))
        self.time_label.pack(side="right", padx=20, pady=12)
        
        # Content
        self.content_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.content_frame.grid(row=1, column=0, sticky="nsew")
        self.content_frame.grid_columnconfigure((0, 1), weight=1)
        self.content_frame.grid_rowconfigure((0, 1), weight=1)
        
        self._show_dashboard()
    
    def _clear_content(self):
        """Clear content area."""
        for widget in self.content_frame.winfo_children():
            widget.destroy()
    
    def _show_dashboard(self):
        """Show dashboard - optimized."""
        self._clear_content()
        self.page_title.configure(text="Dashboard Overview")
        
        # Stats row
        stats_frame = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        stats_frame.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        stats_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)
        
        self.stat_labels = {}
        stat_items = [
            ("Events", "0", self.colors["accent"]),
            ("Suspicious", "0", self.colors["warning"]),
            ("Alerts", "0", self.colors["danger"]),
            ("Processes", "0", self.colors["success"]),
        ]
        
        for i, (label, value, color) in enumerate(stat_items):
            card = ctk.CTkFrame(stats_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
            card.grid(row=0, column=i, padx=5, sticky="ew")
            
            value_label = ctk.CTkLabel(
                card, text=value,
                font=ctk.CTkFont(size=28, weight="bold"),
                text_color=color
            )
            value_label.pack(pady=(15, 5))
            self.stat_labels[label] = value_label
            
            ctk.CTkLabel(
                card, text=label,
                font=ctk.CTkFont(size=11),
                text_color=self.colors["text_dim"]
            ).pack(pady=(0, 15))
        
        # Events panel
        events_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        events_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 5), pady=5)
        events_frame.grid_rowconfigure(1, weight=1)
        events_frame.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(
            events_frame, text="Recent Events",
            font=ctk.CTkFont(size=14, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=15, pady=10)
        
        self.events_textbox = ctk.CTkTextbox(
            events_frame, fg_color=self.colors["bg_dark"],
            font=ctk.CTkFont(family="Consolas", size=10)
        )
        self.events_textbox.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        
        # Alerts panel
        alerts_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        alerts_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 0), pady=5)
        alerts_frame.grid_rowconfigure(1, weight=1)
        alerts_frame.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(
            alerts_frame, text="Active Alerts",
            font=ctk.CTkFont(size=14, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=15, pady=10)
        
        self.alerts_textbox = ctk.CTkTextbox(
            alerts_frame, fg_color=self.colors["bg_dark"],
            font=ctk.CTkFont(family="Consolas", size=10)
        )
        self.alerts_textbox.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        
        # System stats
        system_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        system_frame.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        
        ctk.CTkLabel(
            system_frame, text="System Status",
            font=ctk.CTkFont(size=14, weight="bold")
        ).pack(anchor="w", padx=15, pady=10)
        
        stats_row = ctk.CTkFrame(system_frame, fg_color="transparent")
        stats_row.pack(fill="x", padx=15, pady=(0, 15))
        
        self.cpu_label = ctk.CTkLabel(stats_row, text="CPU: 0%", font=ctk.CTkFont(size=12))
        self.cpu_label.pack(side="left", padx=20)
        
        self.mem_label = ctk.CTkLabel(stats_row, text="Memory: 0%", font=ctk.CTkFont(size=12))
        self.mem_label.pack(side="left", padx=20)
        
        self.proc_label = ctk.CTkLabel(stats_row, text="Processes: 0", font=ctk.CTkFont(size=12))
        self.proc_label.pack(side="left", padx=20)
    
    def _show_processes(self):
        """Show processes view."""
        self._clear_content()
        self.page_title.configure(text="Process Monitor")
        
        # Store all processes for filtering
        self._all_processes = []
        
        # Controls
        controls = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        controls.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        ctk.CTkLabel(controls, text="Filter:", font=ctk.CTkFont(size=12)).pack(side="left", padx=(15, 5), pady=10)
        
        self.process_filter = ctk.CTkEntry(controls, width=200, placeholder_text="Search by name or PID...")
        self.process_filter.pack(side="left", padx=5, pady=10)
        self.process_filter.bind("<KeyRelease>", lambda e: self._apply_process_filter())
        
        ctk.CTkButton(controls, text="Clear", width=60, command=self._clear_filter).pack(side="left", padx=5, pady=10)
        ctk.CTkButton(controls, text="Refresh", width=100, command=self._refresh_processes).pack(side="right", padx=15, pady=10)
        ctk.CTkButton(controls, text="Kill Selected", width=100, fg_color=self.colors["danger"], command=self._kill_process).pack(side="right", padx=5, pady=10)
        
        # Table
        table_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        table_frame.grid(row=1, column=0, sticky="nsew")
        self.content_frame.grid_rowconfigure(1, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)
        
        # Style
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", background="#1a1a2e", foreground="#e8e8e8", fieldbackground="#1a1a2e", rowheight=28)
        style.configure("Treeview.Heading", background="#0f3460", foreground="#e8e8e8")
        style.map("Treeview", background=[("selected", "#e94560")])
        
        columns = ("PID", "Name", "CPU%", "Mem%", "Threads", "Risk")
        self.process_tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        
        for col in columns:
            self.process_tree.heading(col, text=col)
            self.process_tree.column(col, width=80 if col != "Name" else 200)
        
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.process_tree.yview)
        self.process_tree.configure(yscrollcommand=scrollbar.set)
        
        self.process_tree.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        scrollbar.pack(side="right", fill="y", pady=10)
        
        self._refresh_processes()
    
    def _show_network(self):
        """Show network view."""
        self._clear_content()
        self.page_title.configure(text="Network Monitor")
        
        # Stats
        stats_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        stats_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        self.net_stats_label = ctk.CTkLabel(stats_frame, text="Loading...", font=ctk.CTkFont(size=12))
        self.net_stats_label.pack(pady=15)
        
        # Table
        table_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        table_frame.grid(row=1, column=0, sticky="nsew")
        self.content_frame.grid_rowconfigure(1, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)
        
        columns = ("PID", "Process", "Local", "Remote", "Status")
        self.network_tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        
        for col in columns:
            self.network_tree.heading(col, text=col)
            self.network_tree.column(col, width=150 if col in ["Local", "Remote"] else 100)
        
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.network_tree.yview)
        self.network_tree.configure(yscrollcommand=scrollbar.set)
        
        self.network_tree.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        scrollbar.pack(side="right", fill="y", pady=10)
        
        self._refresh_network()
    
    def _show_alerts(self):
        """Show alerts view."""
        self._clear_content()
        self.page_title.configure(text="Security Alerts")
        
        # Controls
        controls = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        controls.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        ctk.CTkButton(controls, text="Refresh", width=100, command=self._refresh_alerts).pack(side="right", padx=15, pady=10)
        ctk.CTkButton(controls, text="False Positive", width=110, fg_color=self.colors["warning"], command=self._mark_false_positive).pack(side="right", padx=5, pady=10)
        ctk.CTkButton(controls, text="Resolve", width=100, fg_color="#0066cc", command=self._resolve_alert).pack(side="right", padx=5, pady=10)
        ctk.CTkButton(controls, text="Acknowledge", width=100, fg_color=self.colors["success"], command=self._acknowledge_alert).pack(side="right", padx=5, pady=10)
        
        # Table
        table_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        table_frame.grid(row=1, column=0, sticky="nsew")
        self.content_frame.grid_rowconfigure(1, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)
        
        columns = ("ID", "Time", "Type", "Score", "Level", "Status")
        self.alerts_tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        
        for col in columns:
            self.alerts_tree.heading(col, text=col)
            self.alerts_tree.column(col, width=120)
        
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.alerts_tree.yview)
        self.alerts_tree.configure(yscrollcommand=scrollbar.set)
        
        self.alerts_tree.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        scrollbar.pack(side="right", fill="y", pady=10)
        
        self._refresh_alerts()
    
    def _show_ai_engine(self):
        """Show AI engine view."""
        self._clear_content()
        self.page_title.configure(text="AI Detection Engine")
        
        # Model info
        model_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        model_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        ctk.CTkLabel(model_frame, text="Model Status", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=10)
        
        try:
            stats = self.controller.get_model_stats()
        except:
            stats = {"model_type": "N/A", "is_trained": False, "total_detections": 0}
        
        info_frame = ctk.CTkFrame(model_frame, fg_color="transparent")
        info_frame.pack(fill="x", padx=15, pady=(0, 15))
        
        ctk.CTkLabel(info_frame, text=f"Type: {stats.get('model_type', 'N/A')}").pack(anchor="w")
        ctk.CTkLabel(info_frame, text=f"Trained: {'Yes' if stats.get('is_trained') else 'No'}").pack(anchor="w")
        ctk.CTkLabel(info_frame, text=f"Detections: {stats.get('total_detections', 0)}").pack(anchor="w")
        
        # Controls
        btn_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        btn_frame.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        
        btns = ctk.CTkFrame(btn_frame, fg_color="transparent")
        btns.pack(pady=15)
        
        ctk.CTkButton(btns, text="Train Model", width=120, command=self._train_model).pack(side="left", padx=5)
        ctk.CTkButton(btns, text="Save Model", width=120, command=self._save_model).pack(side="left", padx=5)
        ctk.CTkButton(btns, text="Load Model", width=120, command=self._load_model).pack(side="left", padx=5)
        
        # Log
        log_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        log_frame.grid(row=2, column=0, sticky="nsew")
        self.content_frame.grid_rowconfigure(2, weight=1)
        
        ctk.CTkLabel(log_frame, text="Detection Log", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=10)
        
        self.ai_log = ctk.CTkTextbox(log_frame, fg_color=self.colors["bg_dark"], font=ctk.CTkFont(family="Consolas", size=10))
        self.ai_log.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        self._refresh_ai_log()
    
    def _show_settings(self):
        """Show settings view."""
        self._clear_content()
        self.page_title.configure(text="Settings")
        
        settings_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        settings_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        
        ctk.CTkLabel(settings_frame, text="System Settings", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=10)
        
        options = ctk.CTkFrame(settings_frame, fg_color="transparent")
        options.pack(fill="x", padx=15, pady=(0, 15))
        # Load current settings from controller so toggles persist
        current_settings = self.controller.get_settings() if hasattr(self.controller, "get_settings") else {}
        self.auto_response_var = ctk.BooleanVar(value=current_settings.get("auto_response", True))
        self.sound_var = ctk.BooleanVar(value=current_settings.get("sound_alerts", True))
        self.popup_sticky_var = ctk.BooleanVar(value=current_settings.get("popup_sticky", False))
        # store timeout in seconds for UI, default 6s
        self.popup_timeout_seconds = ctk.StringVar(value=str(int(current_settings.get("popup_timeout_ms", 6000) / 1000)))

        ctk.CTkCheckBox(options, text="Enable Auto Response", variable=self.auto_response_var).pack(anchor="w", pady=5)
        ctk.CTkCheckBox(options, text="Enable Sound Alerts", variable=self.sound_var).pack(anchor="w", pady=5)
        ctk.CTkCheckBox(options, text="Keep Alert Popups Open (no auto-close)", variable=self.popup_sticky_var).pack(anchor="w", pady=5)

        timeout_frame = ctk.CTkFrame(options, fg_color="transparent")
        timeout_frame.pack(fill="x", pady=5)
        ctk.CTkLabel(timeout_frame, text="Popup Timeout (seconds):", font=ctk.CTkFont(size=12)).pack(side="left")
        ctk.CTkEntry(timeout_frame, width=60, textvariable=self.popup_timeout_seconds).pack(side="left", padx=6)
        
        ctk.CTkButton(settings_frame, text="Save Settings", command=self._save_settings).pack(pady=15)
        
        # DB Management
        db_frame = ctk.CTkFrame(self.content_frame, fg_color=self.colors["bg_medium"], corner_radius=10)
        db_frame.grid(row=1, column=0, sticky="ew")
        
        ctk.CTkLabel(db_frame, text="Database", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=10)
        
        btns = ctk.CTkFrame(db_frame, fg_color="transparent")
        btns.pack(pady=(0, 15))
        
        ctk.CTkButton(btns, text="Cleanup Old Data", width=140, command=self._cleanup_db).pack(side="left", padx=5)
        ctk.CTkButton(btns, text="Export Data", width=140, command=self._export_data).pack(side="left", padx=5)
        ctk.CTkButton(btns, text="Demo Alerts", width=140, command=self._demo_alerts).pack(side="left", padx=5)
    
    # Action methods
    def _toggle_monitoring(self):
        """Toggle monitoring."""
        try:
            if self.controller.is_running():
                self.controller.stop()
                self.start_btn.configure(text="▶ Start Monitoring", fg_color=self.colors["success"])
                self.status_label.configure(text="* System Stopped", text_color=self.colors["warning"])
            else:
                self.controller.start()
                self.start_btn.configure(text="■ Stop Monitoring", fg_color=self.colors["danger"])
                self.status_label.configure(text="● System Active", text_color=self.colors["success"])
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _refresh_processes(self):
        """Refresh process list."""
        try:
            self._all_processes = self.controller.get_processes()[:150]  # Store all processes
            self._apply_process_filter()  # Apply current filter
        except Exception as e:
            logger.error(f"Refresh error: {e}")
    
    def _apply_process_filter(self):
        """Apply filter to process list."""
        if not hasattr(self, 'process_tree') or not hasattr(self, '_all_processes'):
            return
        
        # Get filter text
        filter_text = ""
        if hasattr(self, 'process_filter'):
            filter_text = self.process_filter.get().lower().strip()
        
        # Clear current items
        for item in self.process_tree.get_children():
            self.process_tree.delete(item)
        
        # Filter and display processes
        for proc in self._all_processes:
            # Get process details
            pid = str(proc.get("pid", ""))
            name = proc.get("name", "")
            
            # Check if matches filter
            if filter_text:
                if filter_text not in name.lower() and filter_text not in pid:
                    continue  # Skip if doesn't match
            
            # Add to tree
            risk = proc.get("analysis", {}).get("risk_score", 0) if isinstance(proc.get("analysis"), dict) else 0
            self.process_tree.insert("", "end", values=(
                pid,
                name[:30],
                f"{proc.get('cpu_percent', 0):.1f}",
                f"{proc.get('memory_percent', 0):.1f}",
                proc.get("num_threads", 0),
                f"{risk:.0f}"
            ))
    
    def _clear_filter(self):
        """Clear the filter and show all processes."""
        if hasattr(self, 'process_filter'):
            self.process_filter.delete(0, 'end')
            self._apply_process_filter()
    
    def _kill_process(self):
        """Kill selected process."""
        selection = self.process_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select a process")
            return
        
        values = self.process_tree.item(selection[0])["values"]
        pid = values[0]
        
        if messagebox.askyesno("Confirm", f"Kill process {pid}?"):
            try:
                import psutil
                psutil.Process(int(pid)).terminate()
                messagebox.showinfo("Success", "Process terminated")
                self._refresh_processes()
            except Exception as e:
                messagebox.showerror("Error", str(e))
    
    def _refresh_network(self):
        """Refresh network connections."""
        try:
            connections = self.controller.get_connections()[:100]
            stats = self.controller.get_network_stats()
            
            self.net_stats_label.configure(
                text=f"Sent: {stats.get('bytes_sent_mb', 0):.1f} MB | "
                     f"Received: {stats.get('bytes_recv_mb', 0):.1f} MB | "
                     f"Connections: {stats.get('total_connections', 0)}"
            )
            
            for item in self.network_tree.get_children():
                self.network_tree.delete(item)
            
            for conn in connections:
                self.network_tree.insert("", "end", values=(
                    conn.get("pid", ""),
                    conn.get("process_name", "")[:20],
                    conn.get("local_address", ""),
                    conn.get("remote_address", ""),
                    conn.get("status", "")
                ))
        except Exception as e:
            logger.error(f"Network refresh error: {e}")
    
    def _refresh_alerts(self):
        """Refresh alerts."""
        try:
            alerts = self.controller.get_alerts(limit=50)
            
            for item in self.alerts_tree.get_children():
                self.alerts_tree.delete(item)
            
            for alert in alerts:
                self.alerts_tree.insert("", "end", values=(
                    alert.get("id", ""),
                    alert.get("timestamp", "")[:19],
                    alert.get("event_type", ""),
                    f"{alert.get('risk_score', 0):.0f}",
                    alert.get("risk_level", ""),
                    alert.get("status", "")
                ))
        except Exception as e:
            logger.error(f"Alerts refresh error: {e}")
    
    def _acknowledge_alert(self):
        """Acknowledge alert."""
        if not hasattr(self, 'alerts_tree'):
            return
        selection = self.alerts_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select an alert")
            return
        
        alert_id = self.alerts_tree.item(selection[0])["values"][0]
        try:
            self.controller.acknowledge_alert(alert_id)
            messagebox.showinfo("Success", "Alert acknowledged")
            self._refresh_alerts()
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _resolve_alert(self):
        """Resolve alert - mark as handled."""
        if not hasattr(self, 'alerts_tree'):
            return
        selection = self.alerts_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select an alert")
            return
        
        alert_id = self.alerts_tree.item(selection[0])["values"][0]
        try:
            self.controller.resolve_alert(alert_id, notes="Resolved by analyst")
            messagebox.showinfo("Success", "Alert resolved")
            self._refresh_alerts()
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _mark_false_positive(self):
        """Mark alert as false positive."""
        if not hasattr(self, 'alerts_tree'):
            return
        selection = self.alerts_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Select an alert")
            return
        
        alert_id = self.alerts_tree.item(selection[0])["values"][0]
        if messagebox.askyesno("Confirm", "Mark this alert as false positive?\nThis will help improve the AI model."):
            try:
                self.controller.mark_false_positive(alert_id, notes="Marked as false positive by analyst")
                messagebox.showinfo("Success", "Alert marked as false positive")
                self._refresh_alerts()
            except Exception as e:
                messagebox.showerror("Error", str(e))
    
    def _refresh_ai_log(self):
        """Refresh AI log."""
        try:
            detections = self.controller.get_recent_detections()
            self.ai_log.delete("1.0", "end")
            
            for det in list(detections)[-30:]:
                status = "ANOMALY" if det.get("is_anomaly") else "Normal"
                line = f"[{det.get('timestamp', '')[:19]}] {status} - {det.get('event_type', '')} ({det.get('confidence', 0):.0f}%)\n"
                self.ai_log.insert("end", line)
        except Exception as e:
            logger.error(f"AI log error: {e}")
    
    def _train_model(self):
        """Train AI model."""
        if messagebox.askyesno("Train", "Train the AI model?"):
            try:
                result = self.controller.train_model()
                if result.get("success"):
                    messagebox.showinfo("Success", f"Trained with {result.get('samples', 0)} samples")
                else:
                    messagebox.showwarning("Warning", result.get("error", "Failed"))
            except Exception as e:
                messagebox.showerror("Error", str(e))
    
    def _save_model(self):
        """Save model."""
        try:
            self.controller.save_model()
            messagebox.showinfo("Success", "Model saved")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _load_model(self):
        """Load model."""
        try:
            if self.controller.load_model():
                messagebox.showinfo("Success", "Model loaded")
            else:
                messagebox.showwarning("Warning", "Could not load model")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _generate_report(self):
        """Generate report."""
        try:
            filepath = self.controller.generate_report()
            messagebox.showinfo("Report", f"Saved to:\n{filepath}")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _save_settings(self):
        """Save settings."""
        try:
            # Parse timeout
            try:
                timeout_sec = max(3, min(120, int(float(self.popup_timeout_seconds.get()))))
            except Exception:
                timeout_sec = 6
                self.popup_timeout_seconds.set(str(timeout_sec))

            self.controller.update_settings({
                "auto_response": self.auto_response_var.get(),
                "sound_alerts": self.sound_var.get(),
                "popup_timeout_ms": timeout_sec * 1000,
                "popup_sticky": self.popup_sticky_var.get(),
            })
            messagebox.showinfo("Success", "Settings saved")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _cleanup_db(self):
        """Cleanup database."""
        if messagebox.askyesno("Confirm", "Remove old data?"):
            try:
                result = self.controller.cleanup_database()
                messagebox.showinfo("Done", f"Removed {result.get('events_deleted', 0)} events")
            except Exception as e:
                messagebox.showerror("Error", str(e))
    
    def _export_data(self):
        """Export data."""
        filepath = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if filepath:
            try:
                self.controller.export_data(filepath)
                messagebox.showinfo("Success", f"Exported to {filepath}")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def _demo_alerts(self):
        """Generate synthetic demo events/alerts."""
        try:
            self.controller.generate_demo_events()
            messagebox.showinfo("Demo", "Demo alerts generated")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    
    def _update_dashboard(self):
        """Update dashboard - optimized with throttling."""
        if not self.running:
            return
        
        self._update_counter += 1
        
        # Only update stats every 3rd cycle
        if self._update_counter % 3 == 0:
            try:
                stats = self.controller.get_statistics()
                
                if hasattr(self, 'stat_labels') and self.stat_labels:
                    self.stat_labels.get("Events", ctk.CTkLabel(self)).configure(text=str(stats.get("total_events", 0)))
                    self.stat_labels.get("Suspicious", ctk.CTkLabel(self)).configure(text=str(stats.get("suspicious_events", 0)))
                    self.stat_labels.get("Alerts", ctk.CTkLabel(self)).configure(text=str(stats.get("alerts", 0)))
                    self.stat_labels.get("Processes", ctk.CTkLabel(self)).configure(text=str(stats.get("processes", 0)))
                
                system = self.controller.get_system_stats()
                if hasattr(self, 'cpu_label'):
                    self.cpu_label.configure(text=f"CPU: {system.get('cpu_percent', 0):.1f}%")
                    self.mem_label.configure(text=f"Memory: {system.get('memory_percent', 0):.1f}%")
                    self.proc_label.configure(text=f"Processes: {system.get('process_count', 0)}")
            except Exception as e:
                logger.debug(f"Update error: {e}")
        
        # Update events less frequently
        if self._update_counter % 5 == 0:
            try:
                if hasattr(self, 'events_textbox'):
                    events = self.controller.get_recent_events(15)
                    self.events_textbox.delete("1.0", "end")
                    for event in events:
                        ts = event.get("timestamp", "")[:19]
                        etype = event.get("type", "")
                        risk = event.get("risk_result", {}).get("final_score") or event.get("analysis", {}).get("risk_score", 0)
                        self.events_textbox.insert("end", f"[{ts}] {etype} (Risk: {risk:.0f})\n")
                
                if hasattr(self, 'alerts_textbox'):
                    alerts = self.controller.get_alerts(limit=10)
                    self.alerts_textbox.delete("1.0", "end")
                    for alert in alerts:
                        level = alert.get("risk_level", "")
                        score = alert.get("risk_score", 0)
                        self.alerts_textbox.insert("end", f"[{level}] Score: {score:.0f}\n")
            except:
                pass

        # Check for new alerts and show popup (non-blocking)
        try:
            alerts = self.controller.get_alerts(limit=10)
            for alert in alerts:
                alert_id = alert.get("id")
                if alert_id and alert_id not in self._seen_alert_ids:
                    # Only popup for MEDIUM+ new alerts
                    if alert.get("risk_level") in ["MEDIUM", "HIGH", "CRITICAL"]:
                        self._show_alert_popup(alert)
                    self._seen_alert_ids.add(alert_id)
            # Keep set bounded
            if len(self._seen_alert_ids) > 200:
                self._seen_alert_ids = set(list(self._seen_alert_ids)[-100:])
        except Exception as e:
            logger.debug(f"Alert popup check error: {e}")
    
    def _schedule_updates(self):
        """Schedule periodic updates - longer interval."""
        self.time_label.configure(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self._update_dashboard()
        
        if self.running:
            self.after(3000, self._schedule_updates)  # 3 seconds instead of 1-2
    
    def _show_alert_popup(self, alert: dict):
        """Show a small non-blocking popup for new alerts."""
        try:
            # Respect sticky/timeout settings
            popup_sticky = False
            popup_timeout_ms = 6000
            if hasattr(self, "controller") and hasattr(self.controller, "get_settings"):
                s = self.controller.get_settings()
                popup_sticky = s.get("popup_sticky", False)
                popup_timeout_ms = s.get("popup_timeout_ms", 6000)

            top = ctk.CTkToplevel(self)
            top.title("New Alert")
            top.attributes("-topmost", True)
            top.geometry("320x140+20+20")
            top.configure(fg_color=self.colors["bg_medium"])
            top.resizable(False, False)

            level = alert.get("risk_level", "INFO")
            score = alert.get("risk_score", 0)
            atype = alert.get("event_type", "unknown")
            factors = alert.get("risk_factors", [])
            factors_text = ", ".join(factors[:2]) if factors else "No details"

            ctk.CTkLabel(top, text=f"Level: {level} (Score: {score:.0f})",
                         font=ctk.CTkFont(size=14, weight="bold"),
                         text_color=self.colors["accent"]).pack(pady=(10, 5))
            ctk.CTkLabel(top, text=f"Type: {atype}", font=ctk.CTkFont(size=12)).pack(pady=2)
            ctk.CTkLabel(top, text=f"Factors: {factors_text}",
                         font=ctk.CTkFont(size=11),
                         text_color=self.colors["text_dim"]).pack(pady=2)

            ctk.CTkButton(top, text="Acknowledge", width=100,
                          command=lambda: (self._ack_popup(top, alert.get("id")))).pack(pady=8)

            # Auto-close unless sticky
            if not popup_sticky:
                top.after(popup_timeout_ms, top.destroy)
        except Exception as e:
            logger.debug(f"Popup error: {e}")

    def _ack_popup(self, window, alert_id: str):
        """Acknowledge alert from popup."""
        try:
            if alert_id:
                self.controller.acknowledge_alert(alert_id)
            window.destroy()
        except Exception:
            window.destroy()

    def _on_close(self):
        """Handle close."""
        if messagebox.askyesno("Quit", "Exit AI-EDR?"):
            self.running = False
            try:
                self.controller.stop()
            except:
                pass
            self.destroy()
