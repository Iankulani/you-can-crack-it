"""
Accurate Cyber Defense You can Crack it
---------------------------------------------------------------------
Includes SSH credential testing, network monitoring, and Telegram integration.
ONLY for authorized security testing on systems you own or have explicit permission to test.
"""

import sys
import paramiko
import socket
import time
import threading
import json
import os
import subprocess
import requests
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path

# PyQt5 imports
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                             QLabel, QLineEdit, QPushButton, QTextEdit, QProgressBar,
                             QFileDialog, QMessageBox, QGroupBox, QSpinBox, QTabWidget,
                             QListWidget, QSplitter, QToolBar, QAction, QStatusBar,
                             QInputDialog, QSystemTrayIcon, QMenu, QDialog)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QSettings
from PyQt5.QtGui import QFont, QPalette, QColor, QIcon, QTextCursor

# Constants
MAX_ATTEMPTS_PER_ACCOUNT = 3
DELAY_BETWEEN_ATTEMPTS = 5
MAX_THREADS = 5
CONFIG_FILE = "cyber_tool_config.json"

class CommandHistory:
    def __init__(self, max_size=100):
        self.history = []
        self.max_size = max_size
        self.current_index = -1
    
    def add_command(self, command):
        if command.strip() and (not self.history or self.history[-1] != command):
            self.history.append(command)
            if len(self.history) > self.max_size:
                self.history.pop(0)
        self.current_index = len(self.history)
    
    def get_previous(self):
        if not self.history:
            return ""
        if self.current_index > 0:
            self.current_index -= 1
        return self.history[self.current_index] if self.current_index >= 0 else ""
    
    def get_next(self):
        if not self.history:
            return ""
        if self.current_index < len(self.history) - 1:
            self.current_index += 1
            return self.history[self.current_index]
        else:
            self.current_index = len(self.history)
            return ""
    
    def get_all(self):
        return self.history.copy()

class TelegramBot:
    def __init__(self):
        self.token = None
        self.chat_id = None
        self.base_url = "https://api.telegram.org/bot"
    
    def configure(self, token, chat_id):
        self.token = token
        self.chat_id = chat_id
        return self.test_connection()
    
    def test_connection(self):
        if not self.token or not self.chat_id:
            return False, "Token or Chat ID not configured"
        
        try:
            url = f"{self.base_url}{self.token}/getMe"
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                return True, "Connection successful"
            else:
                return False, f"API error: {response.status_code}"
        except Exception as e:
            return False, f"Connection failed: {str(e)}"
    
    def send_message(self, message):
        if not self.token or not self.chat_id:
            return False, "Telegram not configured"
        
        try:
            url = f"{self.base_url}{self.token}/sendMessage"
            payload = {
                'chat_id': self.chat_id,
                'text': message,
                'parse_mode': 'HTML'
            }
            response = requests.post(url, json=payload, timeout=10)
            return response.status_code == 200, f"Status: {response.status_code}"
        except Exception as e:
            return False, f"Send failed: {str(e)}"

class NetworkMonitor:
    def __init__(self):
        self.monitoring = False
        self.monitored_ips = set()
        self.telegram_bot = None
    
    def start_monitoring(self, ip, telegram_bot=None):
        if ip in self.monitored_ips:
            return False, f"Already monitoring {ip}"
        
        self.monitored_ips.add(ip)
        self.monitoring = True
        self.telegram_bot = telegram_bot
        return True, f"Started monitoring {ip}"
    
    def stop_monitoring(self, ip=None):
        if ip:
            if ip in self.monitored_ips:
                self.monitored_ips.remove(ip)
                return True, f"Stopped monitoring {ip}"
            else:
                return False, f"Not monitoring {ip}"
        else:
            self.monitored_ips.clear()
            self.monitoring = False
            return True, "Stopped all monitoring"
    
    def check_host(self, ip):
        try:
            if os.name == 'nt':  # Windows
                param = '-n'
            else:  # Unix/Linux
                param = '-c'
            
            result = subprocess.run(
                ['ping', param, '1', ip],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except:
            return False

class SSHTestResult:
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    ERROR = "ERROR"

class SSHWorkerThread(QThread):
    update_signal = pyqtSignal(str, str, str)
    progress_signal = pyqtSignal(int)
    completed_signal = pyqtSignal(int, int, int)
    status_signal = pyqtSignal(str)

    def __init__(self, target_ip, target_port, username_list, password_list, max_threads):
        super().__init__()
        self.target_ip = target_ip
        self.target_port = target_port
        self.username_list = username_list
        self.password_list = password_list
        self.max_threads = min(max_threads, MAX_THREADS)
        self.stop_event = threading.Event()
        self.cred_queue = threading.Queue()
        self.lock = threading.Lock()
        self.completed = 0
        self.successful = 0
        self.failed = 0
        self.errors = 0
        self.total = 0

    def run(self):
        # Fill the credential queue
        for username in self.username_list:
            for password in self.password_list:
                self.cred_queue.put((username, password))

        self.total = self.cred_queue.qsize()
        self.status_signal.emit(f"Testing {self.total} credential combinations...")

        # Worker function for threads
        def worker():
            while not self.cred_queue.empty() and not self.stop_event.is_set():
                try:
                    username, password = self.cred_queue.get_nowait()
                    result = self.test_credentials(username, password)
                    
                    with self.lock:
                        if result == SSHTestResult.SUCCESS:
                            self.successful += 1
                            self.update_signal.emit(username, password, "SUCCESS")
                        elif result == SSHTestResult.FAILURE:
                            self.failed += 1
                            self.update_signal.emit(username, password, "FAILURE")
                        else:
                            self.errors += 1
                            self.update_signal.emit(username, password, "ERROR")
                        
                        self.completed += 1
                        progress = int((self.completed / self.total) * 100)
                        self.progress_signal.emit(progress)
                        self.cred_queue.task_done()
                        
                        # Rate limiting
                        time.sleep(DELAY_BETWEEN_ATTEMPTS)
                        
                except Exception as e:
                    break

        # Create and start threads
        threads = []
        for _ in range(self.max_threads):
            t = threading.Thread(target=worker)
            t.start()
            threads.append(t)

        # Wait for threads to complete
        for t in threads:
            t.join()

        self.completed_signal.emit(self.successful, self.failed, self.errors)

    def test_credentials(self, username: str, password: str) -> str:
        if self.stop_event.is_set():
            return SSHTestResult.ERROR

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            client.connect(
                self.target_ip,
                port=self.target_port,
                username=username,
                password=password,
                timeout=10,
                banner_timeout=10
            )
            client.close()
            return SSHTestResult.SUCCESS
        except paramiko.AuthenticationException:
            return SSHTestResult.FAILURE
        except (paramiko.SSHException, socket.error):
            return SSHTestResult.ERROR
        finally:
            try:
                client.close()
            except:
                pass

    def stop(self):
        self.stop_event.set()

class CommandProcessor:
    def __init__(self, network_monitor, telegram_bot, ssh_tester):
        self.network_monitor = network_monitor
        self.telegram_bot = telegram_bot
        self.ssh_tester = ssh_tester
        self.commands = {
            'help': self.show_help,
            'ping': self.ping_ip,
            'start monitoring': self.start_monitoring,
            'stop': self.stop_monitoring,
            'config telegram token': self.config_telegram_token,
            'config telegram chat_id': self.config_telegram_chat_id,
            'clear': self.clear_screen,
            'history': self.show_history,
            'test telegram': self.test_telegram,
            'status': self.show_status
        }
    
    def process_command(self, command, output_callback=None):
        cmd_parts = command.strip().lower().split()
        if not cmd_parts:
            return "No command entered"
        
        main_cmd = cmd_parts[0]
        
        # Handle multi-word commands
        if len(cmd_parts) >= 2:
            two_word_cmd = f"{main_cmd} {cmd_parts[1]}"
            if two_word_cmd in self.commands:
                return self.commands[two_word_cmd](cmd_parts[2:], output_callback)
        
        if main_cmd in self.commands:
            return self.commands[main_cmd](cmd_parts[1:], output_callback)
        else:
            return f"Unknown command: {command}\nType 'help' for available commands."
    
    def show_help(self, args, output_callback):
        help_text = """
Available Commands:
------------------
help - Show this help message
ping <ip> - Ping an IP address
start monitoring <ip> - Start monitoring an IP
stop [ip] - Stop monitoring specific IP or all
config telegram token <token> - Set Telegram bot token
config telegram chat_id <id> - Set Telegram chat ID
test telegram - Test Telegram connection
status - Show current monitoring status
clear - Clear the screen
history - Show command history

SSH Testing (GUI):
-----------------
Use the GUI tabs for SSH credential testing
"""
        return help_text
    
    def ping_ip(self, args, output_callback):
        if not args:
            return "Usage: ping <ip_address>"
        
        ip = args[0]
        monitor = NetworkMonitor()
        is_alive = monitor.check_host(ip)
        status = "alive" if is_alive else "unreachable"
        return f"Ping result for {ip}: {status}"
    
    def start_monitoring(self, args, output_callback):
        if not args:
            return "Usage: start monitoring <ip_address>"
        
        ip = args[0]
        success, message = self.network_monitor.start_monitoring(ip, self.telegram_bot)
        return message
    
    def stop_monitoring(self, args, output_callback):
        ip = args[0] if args else None
        success, message = self.network_monitor.stop_monitoring(ip)
        return message
    
    def config_telegram_token(self, args, output_callback):
        if not args:
            return "Usage: config telegram token <your_bot_token>"
        
        token = args[0]
        if self.telegram_bot.chat_id:
            success, message = self.telegram_bot.configure(token, self.telegram_bot.chat_id)
        else:
            self.telegram_bot.token = token
            success, message = True, "Token set (configure chat_id to complete setup)"
        
        return message
    
    def config_telegram_chat_id(self, args, output_callback):
        if not args:
            return "Usage: config telegram chat_id <your_chat_id>"
        
        chat_id = args[0]
        if self.telegram_bot.token:
            success, message = self.telegram_bot.configure(self.telegram_bot.token, chat_id)
        else:
            self.telegram_bot.chat_id = chat_id
            success, message = True, "Chat ID set (configure token to complete setup)"
        
        return message
    
    def test_telegram(self, args, output_callback):
        if not self.telegram_bot.token or not self.telegram_bot.chat_id:
            return "Telegram not fully configured. Set both token and chat_id."
        
        success, message = self.telegram_bot.send_message("🔒 you can crack it \nThis is a test of your Telegram integration.")
        return f"Telegram test: {message}"
    
    def clear_screen(self, args, output_callback):
        if output_callback:
            output_callback("clear")
        return "Screen cleared"
    
    def show_history(self, args, output_callback):
        # This will be handled by the main window
        return "show_history"
    
    def show_status(self, args, output_callback):
        status_lines = ["Current Status:"]
        status_lines.append(f"Monitoring: {len(self.network_monitor.monitored_ips)} IPs")
        
        for ip in self.network_monitor.monitored_ips:
            is_alive = self.network_monitor.check_host(ip)
            status = "online" if is_alive else "offline"
            status_lines.append(f"  {ip}: {status}")
        
        status_lines.append(f"Telegram: {'Configured' if self.telegram_bot.token and self.telegram_bot.chat_id else 'Not configured'}")
        
        return "\n".join(status_lines)

class CyberSecurityTool(QMainWindow):
    def __init__(self):
        super().__init__()
        self.telegram_bot = TelegramBot()
        self.network_monitor = NetworkMonitor()
        self.command_processor = CommandProcessor(self.network_monitor, self.telegram_bot, None)
        self.command_history = CommandHistory()
        self.ssh_worker = None
        self.monitoring_timer = QTimer()
        
        self.init_ui()
        self.load_config()
        
        # Setup monitoring timer
        self.monitoring_timer.timeout.connect(self.check_monitored_hosts)
        self.monitoring_timer.start(30000)  # Check every 30 seconds
    
    def init_ui(self):
        self.setWindowTitle("You Can Crack it")
        self.setGeometry(100, 100, 1200, 800)
        
        # Central widget with tabs
        self.tab_widget = QTabWidget()
        self.setCentralWidget(self.tab_widget)
        
        # Create tabs
        self.create_command_tab()
        self.create_ssh_tab()
        self.create_monitoring_tab()
        self.create_config_tab()
        
        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")
        
        # Apply blue/purple/orange theme
        self.apply_blue_purple_orange_theme()
    
    def create_command_tab(self):
        command_tab = QWidget()
        layout = QVBoxLayout()
        
        # Command input
        input_layout = QHBoxLayout()
        self.command_input = QLineEdit()
        self.command_input.setPlaceholderText("Enter command (type 'help' for available commands)")
        self.command_input.returnPressed.connect(self.execute_command)
        self.command_input.setStyleSheet("""
            QLineEdit {
                background-color: #1e1b2e;
                color: #e0e0ff;
                border: 2px solid #7e57c2;
                border-radius: 5px;
                padding: 8px;
                font-size: 12px;
            }
            QLineEdit:focus {
                border-color: #ff9800;
            }
        """)
        input_layout.addWidget(self.command_input)
        
        self.execute_button = QPushButton("Execute")
        self.execute_button.clicked.connect(self.execute_command)
        self.execute_button.setStyleSheet(self.get_button_style())
        input_layout.addWidget(self.execute_button)
        
        layout.addLayout(input_layout)
        
        # Output display
        self.output_display = QTextEdit()
        self.output_display.setReadOnly(True)
        self.output_display.setStyleSheet("""
            QTextEdit {
                background-color: #1a1625;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 10px;
                font-family: 'Courier New';
                font-size: 11px;
            }
        """)
        layout.addWidget(self.output_display)
        
        # Welcome message
        self.output_display.append("🔒 You Can Crack It")
        self.output_display.append("Type 'help' for available commands\n")
        
        command_tab.setLayout(layout)
        self.tab_widget.addTab(command_tab, "Command Console")
    
    def create_ssh_tab(self):
        ssh_tab = QWidget()
        layout = QVBoxLayout()
        
        # Target group
        target_group = QGroupBox("SSH Target Configuration")
        target_group.setStyleSheet(self.get_group_box_style())
        target_layout = QVBoxLayout()
        
        ip_layout = QHBoxLayout()
        ip_layout.addWidget(QLabel("Target IP:"))
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("192.168.1.1")
        self.ip_input.setStyleSheet(self.get_line_edit_style())
        ip_layout.addWidget(self.ip_input)
        target_layout.addLayout(ip_layout)
        
        port_layout = QHBoxLayout()
        port_layout.addWidget(QLabel("SSH Port:"))
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(22)
        self.port_input.setStyleSheet(self.get_spinbox_style())
        port_layout.addWidget(self.port_input)
        target_layout.addLayout(port_layout)
        
        target_group.setLayout(target_layout)
        layout.addWidget(target_group)
        
        # Credentials group
        creds_group = QGroupBox("Credentials")
        creds_group.setStyleSheet(self.get_group_box_style())
        creds_layout = QVBoxLayout()
        
        user_layout = QHBoxLayout()
        user_layout.addWidget(QLabel("Username List:"))
        self.user_file_input = QLineEdit()
        self.user_file_input.setPlaceholderText("Path to username wordlist")
        self.user_file_input.setStyleSheet(self.get_line_edit_style())
        user_layout.addWidget(self.user_file_input)
        self.user_file_button = QPushButton("Browse...")
        self.user_file_button.clicked.connect(self.browse_user_file)
        self.user_file_button.setStyleSheet(self.get_button_style())
        user_layout.addWidget(self.user_file_button)
        creds_layout.addLayout(user_layout)
        
        pass_layout = QHBoxLayout()
        pass_layout.addWidget(QLabel("Password List:"))
        self.pass_file_input = QLineEdit()
        self.pass_file_input.setPlaceholderText("Path to password wordlist")
        self.pass_file_input.setStyleSheet(self.get_line_edit_style())
        pass_layout.addWidget(self.pass_file_input)
        self.pass_file_button = QPushButton("Browse...")
        self.pass_file_button.clicked.connect(self.browse_pass_file)
        self.pass_file_button.setStyleSheet(self.get_button_style())
        pass_layout.addWidget(self.pass_file_button)
        creds_layout.addLayout(pass_layout)
        
        creds_group.setLayout(creds_layout)
        layout.addWidget(creds_group)
        
        # Options
        options_layout = QHBoxLayout()
        options_layout.addWidget(QLabel("Threads:"))
        self.threads_input = QSpinBox()
        self.threads_input.setRange(1, MAX_THREADS)
        self.threads_input.setValue(1)
        self.threads_input.setStyleSheet(self.get_spinbox_style())
        options_layout.addWidget(self.threads_input)
        options_layout.addStretch()
        
        layout.addLayout(options_layout)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                text-align: center;
                background-color: #1a1625;
                color: #e0e0ff;
            }
            QProgressBar::chunk {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #2196f3, stop:0.5 #7e57c2, stop:1 #ff9800);
                border-radius: 3px;
            }
        """)
        layout.addWidget(self.progress_bar)
        
        # Buttons
        button_layout = QHBoxLayout()
        self.start_ssh_button = QPushButton("Start SSH Test")
        self.start_ssh_button.clicked.connect(self.start_ssh_test)
        self.start_ssh_button.setStyleSheet(self.get_button_style("#2196f3"))
        button_layout.addWidget(self.start_ssh_button)
        
        self.stop_ssh_button = QPushButton("Stop Test")
        self.stop_ssh_button.clicked.connect(self.stop_ssh_test)
        self.stop_ssh_button.setStyleSheet(self.get_button_style("#ff5722"))
        self.stop_ssh_button.setEnabled(False)
        button_layout.addWidget(self.stop_ssh_button)
        
        layout.addLayout(button_layout)
        
        # Results
        self.ssh_results_display = QTextEdit()
        self.ssh_results_display.setReadOnly(True)
        self.ssh_results_display.setStyleSheet("""
            QTextEdit {
                background-color: #1a1625;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 10px;
                font-family: 'Courier New';
                font-size: 11px;
            }
        """)
        layout.addWidget(self.ssh_results_display)
        
        ssh_tab.setLayout(layout)
        self.tab_widget.addTab(ssh_tab, "SSH Testing")
    
    def create_monitoring_tab(self):
        monitoring_tab = QWidget()
        layout = QVBoxLayout()
        
        # Monitoring controls
        controls_layout = QHBoxLayout()
        self.monitor_ip_input = QLineEdit()
        self.monitor_ip_input.setPlaceholderText("IP address to monitor")
        self.monitor_ip_input.setStyleSheet(self.get_line_edit_style())
        controls_layout.addWidget(self.monitor_ip_input)
        
        self.start_monitor_button = QPushButton("Start Monitoring")
        self.start_monitor_button.clicked.connect(self.start_monitoring_gui)
        self.start_monitor_button.setStyleSheet(self.get_button_style("#2196f3"))
        controls_layout.addWidget(self.start_monitor_button)
        
        self.stop_monitor_button = QPushButton("Stop All Monitoring")
        self.stop_monitor_button.clicked.connect(self.stop_all_monitoring)
        self.stop_monitor_button.setStyleSheet(self.get_button_style("#ff5722"))
        controls_layout.addWidget(self.stop_monitor_button)
        
        layout.addLayout(controls_layout)
        
        # Monitored hosts list
        self.monitored_list = QListWidget()
        self.monitored_list.setStyleSheet("""
            QListWidget {
                background-color: #1a1625;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 5px;
                font-size: 11px;
            }
            QListWidget::item {
                padding: 5px;
                border-bottom: 1px solid #2d2a3e;
            }
            QListWidget::item:selected {
                background-color: #7e57c2;
                color: white;
            }
        """)
        layout.addWidget(self.monitored_list)
        
        # Status display
        self.monitor_status_display = QTextEdit()
        self.monitor_status_display.setReadOnly(True)
        self.monitor_status_display.setStyleSheet("""
            QTextEdit {
                background-color: #1a1625;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 10px;
                font-family: 'Courier New';
                font-size: 11px;
            }
        """)
        layout.addWidget(self.monitor_status_display)
        
        monitoring_tab.setLayout(layout)
        self.tab_widget.addTab(monitoring_tab, "Network Monitoring")
    
    def create_config_tab(self):
        config_tab = QWidget()
        layout = QVBoxLayout()
        
        # Telegram configuration
        telegram_group = QGroupBox("Telegram Configuration")
        telegram_group.setStyleSheet(self.get_group_box_style())
        telegram_layout = QVBoxLayout()
        
        token_layout = QHBoxLayout()
        token_layout.addWidget(QLabel("Bot Token:"))
        self.telegram_token_input = QLineEdit()
        self.telegram_token_input.setPlaceholderText("Your Telegram bot token")
        self.telegram_token_input.setStyleSheet(self.get_line_edit_style())
        token_layout.addWidget(self.telegram_token_input)
        telegram_layout.addLayout(token_layout)
        
        chat_id_layout = QHBoxLayout()
        chat_id_layout.addWidget(QLabel("Chat ID:"))
        self.telegram_chat_id_input = QLineEdit()
        self.telegram_chat_id_input.setPlaceholderText("Your Telegram chat ID")
        self.telegram_chat_id_input.setStyleSheet(self.get_line_edit_style())
        chat_id_layout.addWidget(self.telegram_chat_id_input)
        telegram_layout.addLayout(chat_id_layout)
        
        test_telegram_button = QPushButton("Test Telegram Connection")
        test_telegram_button.clicked.connect(self.test_telegram_connection)
        test_telegram_button.setStyleSheet(self.get_button_style("#7e57c2"))
        telegram_layout.addWidget(test_telegram_button)
        
        telegram_group.setLayout(telegram_layout)
        layout.addWidget(telegram_group)
        
        # Configuration management
        config_buttons_layout = QHBoxLayout()
        self.save_config_button = QPushButton("Save Configuration")
        self.save_config_button.clicked.connect(self.save_config)
        self.save_config_button.setStyleSheet(self.get_button_style("#2196f3"))
        config_buttons_layout.addWidget(self.save_config_button)
        
        self.load_config_button = QPushButton("Load Configuration")
        self.load_config_button.clicked.connect(self.load_config)
        self.load_config_button.setStyleSheet(self.get_button_style("#ff9800"))
        config_buttons_layout.addWidget(self.load_config_button)
        
        layout.addLayout(config_buttons_layout)
        
        config_tab.setLayout(layout)
        self.tab_widget.addTab(config_tab, "Configuration")
    
    def get_button_style(self, base_color="#7e57c2"):
        return f"""
            QPushButton {{
                background-color: {base_color};
                color: white;
                border: none;
                border-radius: 5px;
                padding: 8px 15px;
                font-weight: bold;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background-color: {self.adjust_color_brightness(base_color, 1.2)};
            }}
            QPushButton:pressed {{
                background-color: {self.adjust_color_brightness(base_color, 0.8)};
            }}
            QPushButton:disabled {{
                background-color: #5d4d7f;
                color: #a0a0a0;
            }}
        """
    
    def get_group_box_style(self):
        return """
            QGroupBox {
                font-weight: bold;
                font-size: 12px;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
                color: #ff9800;
            }
        """
    
    def get_line_edit_style(self):
        return """
            QLineEdit {
                background-color: #1e1b2e;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 8px;
                font-size: 11px;
            }
            QLineEdit:focus {
                border-color: #ff9800;
            }
        """
    
    def get_spinbox_style(self):
        return """
            QSpinBox {
                background-color: #1e1b2e;
                color: #e0e0ff;
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                padding: 8px;
                font-size: 11px;
            }
            QSpinBox:focus {
                border-color: #ff9800;
            }
            QSpinBox::up-button, QSpinBox::down-button {
                background-color: #7e57c2;
                border: none;
                border-radius: 2px;
            }
        """
    
    def adjust_color_brightness(self, hex_color, factor):
        """Adjust color brightness by factor (1.0 = same, >1.0 = brighter, <1.0 = darker)"""
        hex_color = hex_color.lstrip('#')
        r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
        r = min(255, int(r * factor))
        g = min(255, int(g * factor))
        b = min(255, int(b * factor))
        return f"#{r:02x}{g:02x}{b:02x}"
    
    def apply_blue_purple_orange_theme(self):
        blue_purple_orange_palette = QPalette()
        
        # Base colors
        blue_purple_orange_palette.setColor(QPalette.Window, QColor(30, 27, 46))  # Dark blue-purple
        blue_purple_orange_palette.setColor(QPalette.WindowText, QColor(224, 224, 255))
        blue_purple_orange_palette.setColor(QPalette.Base, QColor(26, 22, 37))  # Darker blue-purple
        blue_purple_orange_palette.setColor(QPalette.AlternateBase, QColor(45, 42, 62))
        blue_purple_orange_palette.setColor(QPalette.ToolTipBase, QColor(126, 87, 194))
        blue_purple_orange_palette.setColor(QPalette.ToolTipText, Qt.white)
        blue_purple_orange_palette.setColor(QPalette.Text, QColor(224, 224, 255))
        blue_purple_orange_palette.setColor(QPalette.Button, QColor(45, 42, 62))
        blue_purple_orange_palette.setColor(QPalette.ButtonText, QColor(224, 224, 255))
        blue_purple_orange_palette.setColor(QPalette.BrightText, Qt.red)
        blue_purple_orange_palette.setColor(QPalette.Highlight, QColor(255, 152, 0))  # Orange accent
        blue_purple_orange_palette.setColor(QPalette.HighlightedText, Qt.white)
        
        self.setPalette(blue_purple_orange_palette)
        
        # Set tab widget style
        self.tab_widget.setStyleSheet("""
            QTabWidget::pane {
                border: 2px solid #5d4d7f;
                border-radius: 5px;
                background-color: #1a1625;
            }
            QTabWidget::tab-bar {
                alignment: center;
            }
            QTabBar::tab {
                background-color: #2d2a3e;
                color: #e0e0ff;
                padding: 8px 15px;
                margin: 2px;
                border: 1px solid #5d4d7f;
                border-radius: 5px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #2196f3, stop:0.5 #7e57c2, stop:1 #ff9800);
                color: white;
            }
            QTabBar::tab:hover:!selected {
                background-color: #3d3a4e;
            }
        """)
    
    def execute_command(self):
        command = self.command_input.text().strip()
        if not command:
            return
        
        self.command_history.add_command(command)
        self.command_input.clear()
        
        # Process command
        result = self.command_processor.process_command(command, self.command_output_callback)
        
        if result == "show_history":
            self.show_command_history()
        elif result != "clear":
            self.output_display.append(f"> {command}")
            self.output_display.append(result)
        
        self.output_display.moveCursor(QTextCursor.End)
    
    def command_output_callback(self, message):
        if message == "clear":
            self.output_display.clear()
        else:
            self.output_display.append(message)
    
    def show_command_history(self):
        history = self.command_history.get_all()
        if not history:
            self.output_display.append("No command history")
            return
        
        self.output_display.append("Command History:")
        for i, cmd in enumerate(history, 1):
            self.output_display.append(f"{i:3d}. {cmd}")
    
    def browse_user_file(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Select Username Wordlist", "", "Text Files (*.txt);;All Files (*)")
        if filename:
            self.user_file_input.setText(filename)
    
    def browse_pass_file(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Select Password Wordlist", "", "Text Files (*.txt);;All Files (*)")
        if filename:
            self.pass_file_input.setText(filename)
    
    def start_ssh_test(self):
        # Validation and ethical warnings
        if not self.validate_ssh_inputs():
            return
        
        reply = QMessageBox.question(
            self, "Ethical Warning",
            "This tool should only be used against systems you own or have explicit written permission to test.\n\n"
            "Unauthorized access is illegal. Do you have proper authorization?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        
        if reply != QMessageBox.Yes:
            self.status_bar.showMessage("SSH testing aborted - authorization not confirmed")
            return
        
        self.perform_ssh_test()
    
    def validate_ssh_inputs(self):
        ip = self.ip_input.text().strip()
        if not self.is_valid_ip(ip):
            QMessageBox.warning(self, "Invalid Input", "Please enter a valid IP address")
            return False
        
        user_file = self.user_file_input.text().strip()
        pass_file = self.pass_file_input.text().strip()
        
        if not user_file or not pass_file:
            QMessageBox.warning(self, "Invalid Input", "Please select both username and password wordlists")
            return False
        
        return True
    
    def is_valid_ip(self, ip):
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False
    
    def perform_ssh_test(self):
        ip = self.ip_input.text().strip()
        port = self.port_input.value()
        user_file = self.user_file_input.text().strip()
        pass_file = self.pass_file_input.text().strip()
        threads = self.threads_input.value()
        
        try:
            with open(user_file, 'r', errors='ignore') as f:
                usernames = [line.strip() for line in f if line.strip()]
            
            with open(pass_file, 'r', errors='ignore') as f:
                passwords = [line.strip() for line in f if line.strip()]
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to load wordlists: {str(e)}")
            return
        
        if not usernames or not passwords:
            QMessageBox.warning(self, "Error", "Wordlists cannot be empty")
            return
        
        self.ssh_results_display.clear()
        self.progress_bar.setValue(0)
        
        self.start_ssh_button.setEnabled(False)
        self.stop_ssh_button.setEnabled(True)
        
        self.ssh_worker = SSHWorkerThread(ip, port, usernames, passwords, threads)
        self.ssh_worker.update_signal.connect(self.update_ssh_results)
        self.ssh_worker.progress_signal.connect(self.update_ssh_progress)
        self.ssh_worker.completed_signal.connect(self.ssh_test_completed)
        self.ssh_worker.status_signal.connect(self.status_bar.showMessage)
        self.ssh_worker.start()
    
    def update_ssh_results(self, username, password, result):
        if result == "SUCCESS":
            color = "#00FF00"  # Green for success
            prefix = "[SUCCESS]"
        elif result == "FAILURE":
            color = "#FFFF00"  # Yellow for failure
            prefix = "[FAILURE]"
        else:
            color = "#FF0000"  # Red for error
            prefix = "[ERROR]"
        
        self.ssh_results_display.append(
            f'<span style="color:{color}">{prefix} {username}:{password}</span>'
        )
    
    def update_ssh_progress(self, value):
        self.progress_bar.setValue(value)
    
    def ssh_test_completed(self, successful, failed, errors):
        self.start_ssh_button.setEnabled(True)
        self.stop_ssh_button.setEnabled(False)
        
        self.status_bar.showMessage(
            f"SSH Testing complete - Successful: {successful}, Failed: {failed}, Errors: {errors}"
        )
        
        if successful > 0:
            QMessageBox.information(
                self, "Test Complete",
                f"Found {successful} valid credential(s)!\n\n"
                "Remember: Only use this information for authorized security improvements."
            )
            
            # Send Telegram notification if configured
            if self.telegram_bot.token and self.telegram_bot.chat_id:
                message = f"🔓 SSH Test Complete\nFound {successful} valid credential(s) for target"
                self.telegram_bot.send_message(message)
    
    def stop_ssh_test(self):
        if self.ssh_worker and self.ssh_worker.isRunning():
            self.ssh_worker.stop()
            self.ssh_worker.wait()
        
        self.start_ssh_button.setEnabled(True)
        self.stop_ssh_button.setEnabled(False)
        self.status_bar.showMessage("SSH Testing stopped by user")
    
    def start_monitoring_gui(self):
        ip = self.monitor_ip_input.text().strip()
        if not ip:
            QMessageBox.warning(self, "Input Error", "Please enter an IP address to monitor")
            return
        
        success, message = self.network_monitor.start_monitoring(ip, self.telegram_bot)
        self.monitor_status_display.append(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
        
        if success:
            self.monitored_list.addItem(ip)
            self.monitor_ip_input.clear()
    
    def stop_all_monitoring(self):
        success, message = self.network_monitor.stop_monitoring()
        self.monitor_status_display.append(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
        self.monitored_list.clear()
    
    def check_monitored_hosts(self):
        if not self.network_monitor.monitoring:
            return
        
        for ip in list(self.network_monitor.monitored_ips):
            is_alive = self.network_monitor.check_host(ip)
            status = "online" if is_alive else "offline"
            
            # Log status changes
            current_time = datetime.now().strftime('%H:%M:%S')
            status_message = f"[{current_time}] {ip} is {status}"
            
            # You could add Telegram notifications for status changes here
    
    def test_telegram_connection(self):
        token = self.telegram_token_input.text().strip()
        chat_id = self.telegram_chat_id_input.text().strip()
        
        if not token or not chat_id:
            QMessageBox.warning(self, "Input Error", "Please enter both token and chat ID")
            return
        
        success, message = self.telegram_bot.configure(token, chat_id)
        
        if success:
            QMessageBox.information(self, "Success", "Telegram connection successful!")
            # Send a test message
            msg_success, msg_result = self.telegram_bot.send_message(
                "✅ Cybersecurity Tool Test\nTelegram integration is working correctly!"
            )
            if msg_success:
                QMessageBox.information(self, "Test Message", "Test message sent successfully!")
            else:
                QMessageBox.warning(self, "Test Message", f"Configuration OK but message failed: {msg_result}")
        else:
            QMessageBox.critical(self, "Connection Failed", f"Telegram connection failed: {message}")
    
    def save_config(self):
        config = {
            'telegram_token': self.telegram_token_input.text(),
            'telegram_chat_id': self.telegram_chat_id_input.text(),
            'monitored_ips': list(self.network_monitor.monitored_ips)
        }
        
        try:
            with open(CONFIG_FILE, 'w') as f:
                json.dump(config, f, indent=2)
            QMessageBox.information(self, "Success", "Configuration saved successfully!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to save configuration: {str(e)}")
    
    def load_config(self):
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, 'r') as f:
                    config = json.load(f)
                
                self.telegram_token_input.setText(config.get('telegram_token', ''))
                self.telegram_chat_id_input.setText(config.get('telegram_chat_id', ''))
                
                # Configure telegram bot if both values are present
                token = config.get('telegram_token')
                chat_id = config.get('telegram_chat_id')
                if token and chat_id:
                    self.telegram_bot.configure(token, chat_id)
                
                # Restore monitored IPs
                for ip in config.get('monitored_ips', []):
                    self.network_monitor.start_monitoring(ip, self.telegram_bot)
                    self.monitored_list.addItem(ip)
                
                self.status_bar.showMessage("Configuration loaded successfully")
            else:
                self.status_bar.showMessage("No saved configuration found")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to load configuration: {str(e)}")

def main():
    app = QApplication(sys.argv)
    
    # Ethical warning
    reply = QMessageBox.question(
        None, "Ethical Use Agreement",
        "You Can Crack it is for EDUCATIONAL PURPOSES ONLY and should only be used:\n\n"
        "• On systems you own\n"
        "• With explicit written permission\n"
        "• In compliance with all applicable laws\n\n"
        "Unauthorized access is illegal and unethical.\n\n"
        "Do you agree to use this tool responsibly?",
        QMessageBox.Yes | QMessageBox.No, QMessageBox.No
    )
    
    if reply != QMessageBox.Yes:
        QMessageBox.information(None, "Exiting", "Tool closed. Remember to always act ethically.")
        sys.exit(0)
    
    window = CyberSecurityTool()
    window.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()