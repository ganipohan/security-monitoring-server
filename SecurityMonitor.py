import os
import time
import socket
import requests
import psutil
import threading
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import re
import json
from collections import defaultdict

# pip install psutil watchdog requests pywin32

class SecurityMonitor:
    def __init__(self, xampp_path="E:/xampp", monitor_paths=None):
        self.xampp_path = xampp_path
        self.htdocs_path = os.path.join(xampp_path, "htdocs")
        
        possible_log_paths = [
            os.path.join(xampp_path, "apache", "logs", "access.log"),
            os.path.join(xampp_path, "apache", "logs", "access_log"),
            os.path.join(xampp_path, "logs", "access.log"),
            os.path.join(xampp_path, "logs", "access_log"),
            "E:/xampp/apache/logs/access.log"
        ]
        
        self.apache_log_path = None
        for path in possible_log_paths:
            if os.path.exists(path):
                self.apache_log_path = path
                print(f"[INFO] Found Apache log: {path}")
                break
        
        if not self.apache_log_path:
            print(f"[WARNING] Apache log not found. Checked paths:")
            for path in possible_log_paths:
                print(f"  - {path}")
         
        self.monitor_paths = monitor_paths or [
            self.htdocs_path,
            "C:/Windows/Temp",
            "C:/Users/Public",
            "C:/ProgramData"
        ]
        
        self.suspicious_files = []
        self.access_log = []
        self.ip_tracker = defaultdict(int)
        self.last_log_position = 0
         
        os.makedirs("logs", exist_ok=True)
         
        self.setup_log_files()
        
    def setup_log_files(self): 
        timestamp = datetime.now().strftime('%Y%m%d')
        self.visitor_log_file = f"logs/visitors_{timestamp}.txt"
        self.security_log_file = f"logs/security_alerts_{timestamp}.txt" 
        self.json_log_file = f"logs/security_alerts_{timestamp}.json"
         
        if not os.path.exists(self.visitor_log_file):
            with open(self.visitor_log_file, 'w', encoding='utf-8') as f:
                f.write("="*100 + "\n")
                f.write("WEBSITE VISITOR LOG\n")
                f.write(f"Date: {datetime.now().strftime('%Y-%m-%d')}\n")
                f.write("="*100 + "\n")
                f.write(f"{'Time':<20} {'IP Address':<15} {'Country':<15} {'Path':<30} {'Status':<8} {'Method':<8}\n")
                f.write("-"*100 + "\n")

    def get_ip_info(self, ip_address): 
        try:
            if ip_address in ['127.0.0.1', 'localhost', '::1']:
                return {
                    'ip': ip_address,
                    'country': 'Local',
                    'city': 'Local',
                    'isp': 'Local',
                    'org': 'Local'
                }
             
            cache_file = f"logs/ip_cache.json"
            ip_cache = {}
            
            if os.path.exists(cache_file):
                try:
                    with open(cache_file, 'r') as f:
                        ip_cache = json.load(f)
                except:
                    pass
            
            if ip_address in ip_cache:
                return ip_cache[ip_address]
             
            response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
            data = response.json()
            
            ip_info = {
                'ip': ip_address,
                'country': data.get('country', 'Unknown'),
                'city': data.get('city', 'Unknown'),
                'isp': data.get('isp', 'Unknown'),
                'org': data.get('org', 'Unknown'),
                'lat': data.get('lat', 'Unknown'),
                'lon': data.get('lon', 'Unknown')
            }
             
            ip_cache[ip_address] = ip_info
            with open(cache_file, 'w') as f:
                json.dump(ip_cache, f, indent=2)
                
            return ip_info
            
        except Exception as e:
            return {
                'ip': ip_address,
                'error': str(e),
                'country': 'Unknown',
                'city': 'Unknown',
                'isp': 'Unknown'
            }

    def monitor_apache_logs(self): 
        if not self.apache_log_path:
            print("[ERROR] Cannot monitor logs - Apache log file not found!")
            print("Please check your XAMPP installation and ensure Apache is running.")
            return
            
        print(f"[INFO] Monitoring Apache logs: {self.apache_log_path}")
         
        suspicious_patterns = [
            r'\.php\?.*eval\(',
            r'\.php\?.*base64_decode\(',
            r'\.php\?.*exec\(',
            r'\.php\?.*system\(',
            r'\.php\?.*shell_exec\(',
            r'/wp-admin/',
            r'/admin/',
            r'\.php\?.*cmd=',
            r'\.php\?.*c=',
            r'/webshell',
            r'\.php\?.*backdoor',
            r'union.*select',
            r'\..\/',
            r'etc/passwd',
            r'cmd\.exe',
            r'\.php\?.*r=',
            r'\.php\?.*x=',
            r'/shell',
            r'config\.php'
        ]
        
        try: 
            if os.path.exists(self.apache_log_path):
                with open(self.apache_log_path, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(0, 2)  
                    self.last_log_position = f.tell()
                    
            while True:
                if os.path.exists(self.apache_log_path):
                    with open(self.apache_log_path, 'r', encoding='utf-8', errors='ignore') as f:
                        f.seek(self.last_log_position)
                        
                        lines = f.readlines()
                        if lines:
                            for line in lines:
                                if line.strip():
                                    self.analyze_access_log(line.strip(), suspicious_patterns)
                            
                            self.last_log_position = f.tell()
                        
                time.sleep(2) 
                        
        except Exception as e:
            print(f"[ERROR] Error monitoring Apache logs: {e}")

    def analyze_access_log(self, log_line, suspicious_patterns): 
        try: 
            log_patterns = [ 
                r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+|-)', 
                r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+|-) "(.*?)" "(.*?)"', 
                r'(\S+) - - \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+|-)', 
                r'(\S+).*?\[(.*?)\].*?"(\S+) (.*?) (\S+)" (\d+) (\d+|-)'
            ]
            
            match = None
            for pattern in log_patterns:
                match = re.match(pattern, log_line)
                if match:
                    break
            
            if not match: 
                parts = log_line.split('"')
                if len(parts) >= 2:
                    ip_part = parts[0].strip()
                    request_part = parts[1] if len(parts) > 1 else ""
                    
                    ip = ip_part.split()[0] if ip_part else "Unknown"
                    
                    if request_part:
                        req_parts = request_part.split()
                        method = req_parts[0] if len(req_parts) > 0 else "GET"
                        path = req_parts[1] if len(req_parts) > 1 else "/"
                        protocol = req_parts[2] if len(req_parts) > 2 else "HTTP/1.1"
                    else:
                        method, path, protocol = "GET", "/", "HTTP/1.1"
                    
                    timestamp = datetime.now().strftime('%d/%b/%Y:%H:%M:%S %z')
                    status = "200"
                    user_agent = "Unknown"
                else:
                    return
            else:
                groups = match.groups()
                if len(groups) >= 6:
                    ip, timestamp, method, path, protocol, status = groups[:6]
                    user_agent = groups[8] if len(groups) > 8 else "Unknown"
                else:
                    return
             
            self.ip_tracker[ip] += 1
             
            self.log_visitor(ip, timestamp, method, path, status)
             
            suspicious = False
            matched_pattern = ""
            for pattern in suspicious_patterns:
                if re.search(pattern, path, re.IGNORECASE):
                    suspicious = True
                    matched_pattern = pattern
                    break
             
            if suspicious:
                self.log_suspicious_activity(ip, timestamp, method, path, status, user_agent, 
                                           f"Suspicious pattern: {matched_pattern}")
             
            if self.ip_tracker[ip] > 100:
                self.log_suspicious_activity(ip, timestamp, method, path, status, user_agent, 
                                           "High frequency access")
                
        except Exception as e:
            print(f"[ERROR] Error analyzing log line: {e}")
            print(f"Log line: {log_line[:100]}...")

    def log_visitor(self, ip, timestamp, method, path, status): 
        try: 
            ip_info = self.get_ip_info(ip)
            country = ip_info.get('country', 'Unknown')
             
            current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
             
            with open(self.visitor_log_file, 'a', encoding='utf-8') as f:
                f.write(f"{current_time:<20} {ip:<15} {country:<15} {path:<30} {status:<8} {method:<8}\n")
             
            print(f"[VISITOR] {current_time} - {ip} ({country}) - {method} {path} - Status: {status}")
            
        except Exception as e:
            print(f"[ERROR] Error logging visitor: {e}")

    def log_suspicious_activity(self, ip, timestamp, method, path, status, user_agent, reason="Suspicious pattern"): 
        try:
            ip_info = self.get_ip_info(ip)
            current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            alert = {
                'timestamp': current_time,
                'log_timestamp': timestamp,
                'ip': ip,
                'method': method,
                'path': path,
                'status': status,
                'user_agent': user_agent,
                'reason': reason,
                'ip_info': ip_info,
                'access_count': self.ip_tracker[ip]
            }
             
            print(f"\n{'='*80}")
            print(f"🚨 SECURITY ALERT!")
            print(f"{'='*80}")
            print(f"Time: {current_time}")
            print(f"IP: {ip} ({ip_info.get('country', 'Unknown')}, {ip_info.get('city', 'Unknown')})")
            print(f"ISP: {ip_info.get('isp', 'Unknown')}")
            print(f"Path: {path}")
            print(f"Method: {method}")
            print(f"Status: {status}")
            print(f"Reason: {reason}")
            print(f"User Agent: {user_agent}")
            print(f"Total Access Count: {self.ip_tracker[ip]}")
            print(f"{'='*80}\n")
             
            with open(self.security_log_file, 'a', encoding='utf-8') as f:
                f.write(f"\n{'='*80}\n")
                f.write(f"SECURITY ALERT - {current_time}\n")
                f.write(f"{'='*80}\n")
                f.write(f"IP Address: {ip}\n")
                f.write(f"Country: {ip_info.get('country', 'Unknown')}\n")
                f.write(f"City: {ip_info.get('city', 'Unknown')}\n")
                f.write(f"ISP: {ip_info.get('isp', 'Unknown')}\n")
                f.write(f"Path Accessed: {path}\n")
                f.write(f"Method: {method}\n")
                f.write(f"Status Code: {status}\n")
                f.write(f"Reason: {reason}\n")
                f.write(f"User Agent: {user_agent}\n")
                f.write(f"Access Count: {self.ip_tracker[ip]}\n")
                f.write(f"{'='*80}\n")
             
            with open(self.json_log_file, 'a', encoding='utf-8') as f:
                json.dump(alert, f, ensure_ascii=False, indent=2)
                f.write('\n')
                
        except Exception as e:
            print(f"[ERROR] Error saving alert: {e}")

    def generate_daily_report(self): 
        try:
            report_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            report_file = f"logs/daily_report_{datetime.now().strftime('%Y%m%d')}.txt"
             
            top_ips = sorted(self.ip_tracker.items(), key=lambda x: x[1], reverse=True)[:10]
            
            with open(report_file, 'w', encoding='utf-8') as f:
                f.write(f"DAILY SECURITY REPORT\n")
                f.write(f"Generated: {report_time}\n")
                f.write(f"{'='*80}\n\n")
                
                f.write(f"TOP 10 IP ADDRESSES BY ACCESS COUNT:\n")
                f.write(f"{'-'*50}\n")
                for ip, count in top_ips:
                    ip_info = self.get_ip_info(ip)
                    f.write(f"{ip:<15} {count:>5} accesses - {ip_info.get('country', 'Unknown')}\n")
                
                f.write(f"\nTOTAL UNIQUE IPs: {len(self.ip_tracker)}\n")
                f.write(f"TOTAL REQUESTS: {sum(self.ip_tracker.values())}\n")
            
            print(f"[INFO] Daily report generated: {report_file}")
            
        except Exception as e:
            print(f"[ERROR] Error generating report: {e}")

class FileMonitor(FileSystemEventHandler): 
    
    def __init__(self, security_monitor):
        self.security_monitor = security_monitor
        self.suspicious_extensions = ['.php', '.jsp', '.asp', '.aspx', '.py', '.pl', '.cgi', '.sh', '.bat', '.exe']
        
    def on_created(self, event):
        if not event.is_directory:
            self.check_suspicious_file(event.src_path, "File Created")
    
    def on_modified(self, event):
        if not event.is_directory:
            self.check_suspicious_file(event.src_path, "File Modified")
    
    def check_suspicious_file(self, file_path, action): 
        try:
            file_name = os.path.basename(file_path)
            file_ext = os.path.splitext(file_name)[1].lower()
             
            if file_ext in self.suspicious_extensions: 
                if self.scan_file_content(file_path):
                    alert_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    print(f"\n🚨 SUSPICIOUS FILE ALERT!")
                    print(f"Action: {action}")
                    print(f"File: {file_path}")
                    print(f"Time: {alert_time}")
                    print("-" * 80)
                     
                    with open('logs/file_alerts.txt', 'a', encoding='utf-8') as f:
                        f.write(f"\n{alert_time} - {action}: {file_path}\n")
                    
        except Exception as e:
            print(f"[ERROR] Error checking file {file_path}: {e}")
    
    def scan_file_content(self, file_path): 
        dangerous_patterns = [
            r'eval\s*\(',
            r'base64_decode\s*\(',
            r'exec\s*\(',
            r'system\s*\(',
            r'shell_exec\s*\(',
            r'passthru\s*\(',
            r'file_get_contents\s*\(',
            r'fopen\s*\(',
            r'fwrite\s*\(',
            r'curl_exec\s*\(',
            r'\$_GET\s*\[',
            r'\$_POST\s*\[',
            r'move_uploaded_file\s*\(',
            r'chmod\s*\(',
            r'@\s*eval\s*\(',
            r'assert\s*\(',
            r'preg_replace.*\/e',
            r'create_function\s*\('
        ]
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(10000) 
                
                for pattern in dangerous_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        return True
                        
        except Exception:
            pass
            
        return False

def monitor_network_connections(): 
    print("[INFO] Monitoring network connections...")
    
    while True:
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    remote_ip = conn.raddr.ip
                    remote_port = conn.raddr.port
                    local_port = conn.laddr.port
                    
                    if local_port in [80, 443, 8080, 8000, 3000]:
                        print(f"[NETWORK] Active connection: {remote_ip}:{remote_port} -> localhost:{local_port}")
            
            time.sleep(30)
            
        except Exception as e:
            print(f"[ERROR] Error monitoring connections: {e}")
            time.sleep(60)

def main():
    print("="*80)
    print("🛡️  SERVER SECURITY MONITOR STARTED")
    print("="*80)
    print("Monitoring for suspicious activities...")
    print("Log files will be created in 'logs/' directory")
    print("="*80)
     
    security_monitor = SecurityMonitor()
    file_monitor = FileMonitor(security_monitor)
     
    observer = Observer()
    for path in security_monitor.monitor_paths:
        if os.path.exists(path):
            observer.schedule(file_monitor, path, recursive=True)
            print(f"[INFO] Monitoring directory: {path}")
        else:
            print(f"[WARNING] Directory not found: {path}")
    
    observer.start()
     
    threads = [
        threading.Thread(target=security_monitor.monitor_apache_logs, daemon=True),
        threading.Thread(target=monitor_network_connections, daemon=True)
    ]
    
    for thread in threads:
        thread.start()
     
    last_report = time.time()
    
    try:
        print(f"\n✅ Security Monitor is running!")
        print(f"📁 Log files location: logs/")
        print(f"👁️  Visitor logs: logs/visitors_*.txt")
        print(f"⚠️  Security alerts: logs/security_alerts_*.txt")
        print(f"📊 Daily reports: logs/daily_report_*.txt")
        print(f"\nPress Ctrl+C to stop monitoring...\n")
        
        while True:
            time.sleep(60)
             
            if time.time() - last_report > 3600:
                security_monitor.generate_daily_report()
                last_report = time.time()
                
    except KeyboardInterrupt:
        print("\n🛑 Shutting down monitor...")
        observer.stop()
    
    observer.join()
    print("✅ Security Monitor stopped.")

if __name__ == "__main__":
    main()