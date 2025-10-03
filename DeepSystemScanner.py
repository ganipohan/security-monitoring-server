import os
import hashlib
import time
import json
from datetime import datetime
import subprocess
import winreg
import socket
import requests

class DeepSystemScanner:
    def __init__(self):
        self.xampp_path = "C:/xampp"
        self.htdocs_path = os.path.join(self.xampp_path, "htdocs")
        self.known_good_hashes = {}
        self.scan_results = {
            'suspicious_files': [],
            'new_files': [],
            'modified_files': [],
            'registry_changes': [],
            'running_processes': [],
            'network_connections': []
        }
    
    def calculate_file_hash(self, file_path):
        """Hitung hash MD5 file"""
        try:
            hash_md5 = hashlib.md5()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_md5.update(chunk)
            return hash_md5.hexdigest()
        except:
            return None
    
    def scan_directory_for_backdoors(self, directory):
        """Scan directory untuk mencari backdoor"""
        print(f"[INFO] Scanning directory: {directory}")
        
        backdoor_signatures = [
            # PHP backdoors
            b'eval($_POST',
            b'eval($_GET',
            b'system($_POST',
            b'system($_GET',
            b'shell_exec($_POST',
            b'shell_exec($_GET',
            b'base64_decode',
            b'gzinflate',
            b'str_rot13',
            b'$_REQUEST',
            b'assert($_POST',
            b'create_function',
            b'preg_replace.*e',
            b'move_uploaded_file',
            
            # Common backdoor names/patterns
            b'c99.php',
            b'r57.php',
            b'webshell',
            b'shell.php',
            b'cmd.php',
            b'backdoor',
            b'b374k',
            b'WSO',
            b'FilesMan',
            
            # Obfuscated patterns
            b'chr(47)',  # "/"
            b'chr(46)',  # "."
            b'\\x',
            b'eval(gzinflate',
            b'eval(base64_decode',
        ]
        
        suspicious_files = []
        
        for root, dirs, files in os.walk(directory):
            for file in files:
                file_path = os.path.join(root, file)
                file_size = 0
                
                try:
                    file_size = os.path.getsize(file_path)
                    
                    # Skip file yang terlalu besar (> 10MB)
                    if file_size > 10 * 1024 * 1024:
                        continue
                    
                    # Cek ekstensi file mencurigakan
                    suspicious_extensions = ['.php', '.php3', '.php4', '.php5', '.phtml', '.phar']
                    if any(file.lower().endswith(ext) for ext in suspicious_extensions):
                        
                        with open(file_path, 'rb') as f:
                            content = f.read()
                            
                            # Cek signature backdoor
                            for signature in backdoor_signatures:
                                if signature.lower() in content.lower():
                                    suspicious_files.append({
                                        'file': file_path,
                                        'size': file_size,
                                        'signature': signature.decode('utf-8', errors='ignore'),
                                        'hash': self.calculate_file_hash(file_path),
                                        'modified': datetime.fromtimestamp(os.path.getmtime(file_path)),
                                        'created': datetime.fromtimestamp(os.path.getctime(file_path))
                                    })
                                    break
                                    
                            # Cek entropy tinggi (mungkin ter-obfuscate)
                            if len(content) > 0:
                                entropy = self.calculate_entropy(content)
                                if entropy > 7.5:  # Threshold entropy tinggi
                                    suspicious_files.append({
                                        'file': file_path,
                                        'size': file_size,
                                        'reason': f'High entropy: {entropy:.2f}',
                                        'hash': self.calculate_file_hash(file_path),
                                        'modified': datetime.fromtimestamp(os.path.getmtime(file_path)),
                                        'created': datetime.fromtimestamp(os.path.getctime(file_path))
                                    })
                
                except Exception as e:
                    continue
        
        return suspicious_files
    
    def calculate_entropy(self, data):
        """Hitung entropy data untuk mendeteksi obfuscation"""
        if not data:
            return 0
        
        entropy = 0
        for x in range(256):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * (p_x).bit_length()
        
        return entropy
    
    def scan_for_new_files(self, baseline_file='file_baseline.json'):
        """Scan untuk file baru sejak baseline terakhir"""
        current_files = {}
        
        # Scan semua file dalam direktori penting
        scan_dirs = [
            self.htdocs_path,
            "C:/Windows/System32",
            "C:/Windows/Temp",
            "C:/Users/Public",
            "C:/ProgramData"
        ]
        
        for directory in scan_dirs:
            if os.path.exists(directory):
                for root, dirs, files in os.walk(directory):
                    for file in files:
                        file_path = os.path.join(root, file)
                        try:
                            stat = os.stat(file_path)
                            current_files[file_path] = {
                                'size': stat.st_size,
                                'modified': stat.st_mtime,
                                'created': stat.st_ctime,
                                'hash': self.calculate_file_hash(file_path)
                            }
                        except:
                            continue
        
        # Load baseline jika ada
        baseline_files = {}
        if os.path.exists(baseline_file):
            try:
                with open(baseline_file, 'r') as f:
                    baseline_files = json.load(f)
            except:
                pass
        
        # Cari file baru
        new_files = []
        for file_path, info in current_files.items():
            if file_path not in baseline_files:
                new_files.append({
                    'file': file_path,
                    'size': info['size'],
                    'created': datetime.fromtimestamp(info['created']),
                    'hash': info['hash']
                })
        
        # Simpan baseline baru
        with open(baseline_file, 'w') as f:
            json.dump(current_files, f, default=str, indent=2)
        
        return new_files
    
    def check_registry_persistence(self):
        """Cek registry untuk persistence mechanism"""
        persistence_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        
        suspicious_entries = []
        
        for hkey, key_path in persistence_keys:
            try:
                key = winreg.OpenKey(hkey, key_path)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        # Cek nilai mencurigakan
                        if any(keyword in value.lower() for keyword in ['php', 'cmd', 'powershell', 'temp', 'public']):
                            suspicious_entries.append({
                                'key': key_path,
                                'name': name,
                                'value': value,
                                'hive': 'HKCU' if hkey == winreg.HKEY_CURRENT_USER else 'HKLM'
                            })
                        i += 1
                    except WindowsError:
                        break
                winreg.CloseKey(key)
            except:
                continue
        
        return suspicious_entries
    
    def scan_running_processes(self):
        """Scan proses yang berjalan untuk aktivitas mencurigakan"""
        suspicious_processes = []
        
        try:
            result = subprocess.run(['tasklist', '/fo', 'csv'], 
                                  capture_output=True, text=True)
            
            lines = result.stdout.split('\n')[1:]  # Skip header
            
            for line in lines:
                if line.strip():
                    parts = [p.strip('"') for p in line.split('","')]
                    if len(parts) >= 2:
                        process_name = parts[0]
                        pid = parts[1]
                        
                        # Proses mencurigakan
                        if any(keyword in process_name.lower() for keyword in 
                               ['cmd.exe', 'powershell.exe', 'php.exe', 'python.exe']):
                            suspicious_processes.append({
                                'name': process_name,
                                'pid': pid,
                                'reason': 'Potentially suspicious process'
                            })
        
        except Exception as e:
            print(f"[ERROR] Error scanning processes: {e}")
        
        return suspicious_processes
    
    def get_network_connections_detailed(self):
        """Mendapatkan detail koneksi jaringan"""
        connections = []
        
        try:
            result = subprocess.run(['netstat', '-ano'], 
                                  capture_output=True, text=True)
            
            lines = result.stdout.split('\n')[4:]  # Skip header
            
            for line in lines:
                if line.strip() and 'ESTABLISHED' in line:
                    parts = line.split()
                    if len(parts) >= 5:
                        local_addr = parts[1]
                        foreign_addr = parts[2]
                        pid = parts[4]
                        
                        # Dapatkan info IP
                        foreign_ip = foreign_addr.split(':')[0]
                        if foreign_ip not in ['127.0.0.1', '0.0.0.0']:
                            ip_info = self.get_ip_geolocation(foreign_ip)
                            connections.append({
                                'local': local_addr,
                                'foreign': foreign_addr,
                                'foreign_ip': foreign_ip,
                                'pid': pid,
                                'ip_info': ip_info
                            })
        
        except Exception as e:
            print(f"[ERROR] Error getting network connections: {e}")
        
        return connections
    
    def get_ip_geolocation(self, ip):
        """Mendapatkan informasi geolokasi IP"""
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
            return response.json()
        except:
            return {'country': 'Unknown', 'city': 'Unknown', 'isp': 'Unknown'}
    
    def run_full_scan(self):
        """Jalankan scan lengkap sistem"""
        print("=== Starting Deep System Scan ===")
        print(f"Scan started at: {datetime.now()}")
        
        # 1. Scan backdoors
        print("\n[1] Scanning for backdoors...")
        self.scan_results['suspicious_files'] = self.scan_directory_for_backdoors(self.htdocs_path)
        
        # Scan direktori lain yang sering digunakan untuk backdoor
        additional_dirs = ["C:/Windows/Temp", "C:/Users/Public", "C:/ProgramData"]
        for directory in additional_dirs:
            if os.path.exists(directory):
                self.scan_results['suspicious_files'].extend(
                    self.scan_directory_for_backdoors(directory)
                )
        
        # 2. Scan file baru
        print("\n[2] Scanning for new files...")
        self.scan_results['new_files'] = self.scan_for_new_files()
        
        # 3. Cek registry
        print("\n[3] Checking registry persistence...")
        self.scan_results['registry_changes'] = self.check_registry_persistence()
        
        # 4. Scan proses
        print("\n[4] Scanning running processes...")
        self.scan_results['running_processes'] = self.scan_running_processes()
        
        # 5. Cek koneksi jaringan
        print("\n[5] Checking network connections...")
        self.scan_results['network_connections'] = self.get_network_connections_detailed()
        
        # Simpan hasil
        self.save_scan_results()
        self.display_results()
    
    def save_scan_results(self):
        """Simpan hasil scan ke file"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"scan_results_{timestamp}.json"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(self.scan_results, f, ensure_ascii=False, 
                         indent=2, default=str)
            print(f"\n[INFO] Scan results saved to: {filename}")
        except Exception as e:
            print(f"[ERROR] Error saving results: {e}")
    
    def display_results(self):
        """Tampilkan ringkasan hasil scan"""
        print("\n" + "="*80)
        print("SCAN RESULTS SUMMARY")
        print("="*80)
        
        if self.scan_results['suspicious_files']:
            print(f"\n🚨 SUSPICIOUS FILES FOUND: {len(self.scan_results['suspicious_files'])}")
            for file_info in self.scan_results['suspicious_files'][:5]:  # Show top 5
                print(f"  - {file_info['file']}")
                print(f"    Reason: {file_info.get('signature', file_info.get('reason', 'Unknown'))}")
        
        if self.scan_results['new_files']:
            print(f"\n📁 NEW FILES DETECTED: {len(self.scan_results['new_files'])}")
            for file_info in self.scan_results['new_files'][:5]:  # Show top 5
                print(f"  - {file_info['file']}")
        
        if self.scan_results['registry_changes']:
            print(f"\n🔧 SUSPICIOUS REGISTRY ENTRIES: {len(self.scan_results['registry_changes'])}")
            for reg_info in self.scan_results['registry_changes']:
                print(f"  - {reg_info['name']}: {reg_info['value']}")
        
        if self.scan_results['running_processes']:
            print(f"\n⚡ SUSPICIOUS PROCESSES: {len(self.scan_results['running_processes'])}")
            for proc_info in self.scan_results['running_processes']:
                print(f"  - {proc_info['name']} (PID: {proc_info['pid']})")
        
        if self.scan_results['network_connections']:
            print(f"\n🌐 ACTIVE CONNECTIONS: {len(self.scan_results['network_connections'])}")
            for conn_info in self.scan_results['network_connections'][:5]:  # Show top 5
                ip_info = conn_info.get('ip_info', {})
                print(f"  - {conn_info['foreign_ip']} ({ip_info.get('country', 'Unknown')})")

def main():
    scanner = DeepSystemScanner()
    scanner.run_full_scan()
    
    print("\n" + "="*80)
    print("Scan completed. Check the generated JSON file for detailed results.")
    print("Run this scanner regularly to detect new threats.")
    print("="*80)

if __name__ == "__main__":
    main()