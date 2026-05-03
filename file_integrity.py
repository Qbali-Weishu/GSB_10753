#!/usr/bin/env python3
import os
import sys
import json
import hashlib
import argparse
import stat
import tempfile
from datetime import datetime
from getpass import getpass

try:
    import paramiko
    from dotenv import load_dotenv
except ImportError:
    print("Please install required packages: pip install paramiko python-dotenv")
    sys.exit(1)


class FileIntegrityChecker:
    """文件完整性检查器，用于生成快照和比较快照"""
    
    def __init__(self):
        pass
    
    def get_file_info(self, file_path):
        """获取文件的详细信息：路径、所有者、权限、SHA256哈希"""
        try:
            stat_info = os.stat(file_path)
            
            # 获取文件权限
            permissions = stat.filemode(stat_info.st_mode)
            
            # 获取所有者（在Linux系统上）
            try:
                import pwd
                owner = pwd.getpwuid(stat_info.st_uid).pw_name
            except (ImportError, KeyError):
                owner = str(stat_info.st_uid)
            
            # 计算SHA256哈希
            sha256_hash = self.calculate_sha256(file_path)
            
            return {
                "path": file_path,
                "owner": owner,
                "permissions": permissions,
                "sha256": sha256_hash,
                "mtime": stat_info.st_mtime
            }
        except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
            return None
    
    def calculate_sha256(self, file_path, block_size=65536):
        """计算文件的SHA256哈希值"""
        sha256 = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                for block in iter(lambda: f.read(block_size), b''):
                    sha256.update(block)
            return sha256.hexdigest()
        except (PermissionError, IsADirectoryError, OSError):
            return None
    
    def generate_snapshot(self, directory, output_file=None):
        """生成指定目录的快照"""
        print(f"Generating snapshot for directory: {directory}")
        
        if not os.path.isdir(directory):
            print(f"Error: {directory} is not a valid directory")
            return None
        
        snapshot = {
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "directory": directory
            },
            "files": {}
        }
        
        # 遍历目录下的所有文件
        for root, dirs, files in os.walk(directory):
            for filename in files:
                file_path = os.path.join(root, filename)
                file_info = self.get_file_info(file_path)
                if file_info:
                    snapshot["files"][file_path] = file_info
        
        # 保存快照到文件
        if output_file:
            try:
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(snapshot, f, ensure_ascii=False, indent=2)
                print(f"Snapshot saved to: {output_file}")
            except Exception as e:
                print(f"Error saving snapshot: {e}")
                return None
        
        return snapshot
    
    def load_snapshot(self, snapshot_file):
        """从文件加载快照"""
        try:
            with open(snapshot_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading snapshot: {e}")
            return None
    
    def compare_snapshots(self, baseline_snapshot, current_snapshot):
        """比较两个快照，找出差异"""
        if not baseline_snapshot or not current_snapshot:
            return None
        
        baseline_files = baseline_snapshot.get("files", {})
        current_files = current_snapshot.get("files", {})
        
        # 找出新增、删除和修改的文件
        added = []
        deleted = []
        modified = []
        
        # 检查新增的文件
        for file_path in current_files:
            if file_path not in baseline_files:
                added.append(file_path)
        
        # 检查删除的文件
        for file_path in baseline_files:
            if file_path not in current_files:
                deleted.append(file_path)
        
        # 检查修改的文件
        for file_path in baseline_files:
            if file_path in current_files:
                baseline_info = baseline_files[file_path]
                current_info = current_files[file_path]
                
                # 比较权限、所有者和哈希值
                if (baseline_info["permissions"] != current_info["permissions"] or
                    baseline_info["owner"] != current_info["owner"] or
                    baseline_info["sha256"] != current_info["sha256"]):
                    modified.append({
                        "path": file_path,
                        "baseline": baseline_info,
                        "current": current_info
                    })
        
        return {
            "added": added,
            "deleted": deleted,
            "modified": modified
        }
    
    def print_comparison_result(self, result):
        """打印比较结果"""
        if not result:
            print("No comparison result available")
            return
        
        added = result.get("added", [])
        deleted = result.get("deleted", [])
        modified = result.get("modified", [])
        
        print("\n" + "="*70)
        print("FILE INTEGRITY CHECK RESULT")
        print("="*70)
        
        if added:
            print(f"\n[+] Added Files ({len(added)}):")
            for file_path in added:
                print(f"    {file_path}")
        
        if deleted:
            print(f"\n[-] Deleted Files ({len(deleted)}):")
            for file_path in deleted:
                print(f"    {file_path}")
        
        if modified:
            print(f"\n[*] Modified Files ({len(modified)}):")
            for item in modified:
                file_path = item["path"]
                baseline = item["baseline"]
                current = item["current"]
                
                print(f"\n    File: {file_path}")
                
                # 检查哪些属性发生了变化
                if baseline["permissions"] != current["permissions"]:
                    print(f"      - Permissions: {baseline['permissions']} -> {current['permissions']}")
                
                if baseline["owner"] != current["owner"]:
                    print(f"      - Owner: {baseline['owner']} -> {current['owner']}")
                
                if baseline["sha256"] != current["sha256"]:
                    if baseline["sha256"] and current["sha256"]:
                        print(f"      - SHA256: {baseline['sha256'][:16]}... -> {current['sha256'][:16]}...")
                    else:
                        print(f"      - SHA256: (unable to compare)")
        
        # 汇总
        total_changes = len(added) + len(deleted) + len(modified)
        if total_changes == 0:
            print("\n[✓] No changes detected. All files are intact.")
        else:
            print(f"\n[!] Total changes detected: {total_changes}")
            print(f"    - Added: {len(added)}")
            print(f"    - Deleted: {len(deleted)}")
            print(f"    - Modified: {len(modified)}")
        
        print("="*70 + "\n")


class RemoteSSHExecutor:
    """远程SSH执行器，用于在远程主机上执行文件完整性检查"""
    
    def __init__(self, host, port=22, username='root', password=None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.client = None
        self.sftp = None
    
    def connect(self):
        """连接到远程主机"""
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=15,
                banner_timeout=15
            )
            self.sftp = self.client.open_sftp()
            print(f"[✓] Connected to {self.host}:{self.port} as {self.username}")
            return True
        except paramiko.AuthenticationException:
            print(f"[✗] Authentication failed for {self.username}@{self.host}")
            return False
        except paramiko.SSHException as e:
            print(f"[✗] SSH connection error: {e}")
            return False
        except Exception as e:
            print(f"[✗] Failed to connect to {self.host}: {e}")
            return False
    
    def execute_command(self, command, timeout=30):
        """在远程主机上执行命令"""
        if not self.client:
            print("[!] Not connected to any host")
            return None
        
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            output = stdout.read().decode('utf-8', errors='replace')
            error = stderr.read().decode('utf-8', errors='replace')
            
            return {
                "exit_code": exit_code,
                "output": output,
                "error": error
            }
        except Exception as e:
            print(f"[!] Error executing command: {e}")
            return None
    
    def file_exists(self, remote_path):
        """检查远程文件是否存在"""
        try:
            self.sftp.stat(remote_path)
            return True
        except FileNotFoundError:
            return False
        except Exception as e:
            print(f"[!] Error checking file existence: {e}")
            return False
    
    def upload_file(self, local_path, remote_path):
        """上传文件到远程主机"""
        try:
            self.sftp.put(local_path, remote_path)
            print(f"[✓] Uploaded {local_path} -> {remote_path}")
            return True
        except Exception as e:
            print(f"[✗] Failed to upload file: {e}")
            return False
    
    def download_file(self, remote_path, local_path):
        """从远程主机下载文件"""
        try:
            self.sftp.get(remote_path, local_path)
            print(f"[✓] Downloaded {remote_path} -> {local_path}")
            return True
        except Exception as e:
            print(f"[✗] Failed to download file: {e}")
            return False
    
    def close(self):
        """关闭连接"""
        if self.sftp:
            self.sftp.close()
        if self.client:
            self.client.close()
            print(f"[✓] Connection to {self.host} closed")


def load_env_config(env_file='.env'):
    """从.env文件加载配置"""
    env_path = os.path.join(os.path.dirname(__file__), env_file)
    if not os.path.exists(env_path):
        env_path = env_file
    
    load_dotenv(env_path)
    
    config = {
        "host": os.getenv('host'),
        "password": os.getenv('password'),
        "port": int(os.getenv('port', 22)),
        "username": os.getenv('username', 'root')
    }
    
    # 检查必要的配置
    if not config['host']:
        print("[✗] Error: 'host' is not set in .env file")
        return None
    
    if not config['password']:
        print("[✗] Error: 'password' is not set in .env file")
        return None
    
    return config


def create_remote_script():
    """创建要在远程服务器上执行的脚本"""
    script_content = '''#!/usr/bin/env python3
import os
import sys
import json
import hashlib
import stat
from datetime import datetime

def get_file_info(file_path):
    """获取文件的详细信息：路径、所有者、权限、SHA256哈希"""
    try:
        stat_info = os.stat(file_path)
        permissions = stat.filemode(stat_info.st_mode)
        
        try:
            import pwd
            owner = pwd.getpwuid(stat_info.st_uid).pw_name
        except (ImportError, KeyError):
            owner = str(stat_info.st_uid)
        
        sha256 = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                for block in iter(lambda: f.read(65536), b''):
                    sha256.update(block)
            sha256_hash = sha256.hexdigest()
        except (PermissionError, IsADirectoryError, OSError):
            sha256_hash = None
        
        return {
            "path": file_path,
            "owner": owner,
            "permissions": permissions,
            "sha256": sha256_hash,
            "mtime": stat_info.st_mtime
        }
    except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
        return None

def generate_snapshot(directory, output_file):
    """生成指定目录的快照"""
    print(f"Generating snapshot for: {directory}")
    
    if not os.path.isdir(directory):
        print(f"Error: {directory} is not a valid directory")
        return False
    
    snapshot = {
        "metadata": {
            "timestamp": datetime.now().isoformat(),
            "directory": directory
        },
        "files": {}
    }
    
    for root, dirs, files in os.walk(directory):
        for filename in files:
            file_path = os.path.join(root, filename)
            file_info = get_file_info(file_path)
            if file_info:
                snapshot["files"][file_path] = file_info
    
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=2)
        print(f"Snapshot saved to: {output_file}")
        print(f"Total files: {len(snapshot['files'])}")
        return True
    except Exception as e:
        print(f"Error saving snapshot: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python remote_snapshot.py <directory> <output_file>")
        sys.exit(1)
    
    directory = sys.argv[1]
    output_file = sys.argv[2]
    
    success = generate_snapshot(directory, output_file)
    sys.exit(0 if success else 1)
'''
    return script_content


def run_remote_test():
    """在远程服务器上运行完整的测试流程"""
    print("\n" + "="*70)
    print("FILE INTEGRITY CHECKER - REMOTE TEST")
    print("="*70)
    
    # 加载SSH配置
    print("\n[1/7] Loading SSH configuration...")
    config = load_env_config()
    if not config:
        print("[✗] Failed to load SSH configuration from .env file")
        sys.exit(1)
    print(f"    Host: {config['host']}")
    print(f"    Port: {config['port']}")
    print(f"    Username: {config['username']}")
    
    # 连接到远程服务器
    print("\n[2/7] Connecting to remote server...")
    ssh = RemoteSSHExecutor(
        host=config['host'],
        port=config['port'],
        username=config['username'],
        password=config['password']
    )
    
    if not ssh.connect():
        print("[✗] Failed to connect to remote server")
        sys.exit(1)
    
    try:
        # 创建测试目录和文件
        print("\n[3/7] Setting up test environment on remote server...")
        
        # 使用 /tmp 目录作为测试目录
        test_dir = "/tmp/integrity_test"
        test_file = os.path.join(test_dir, "test_file.txt")
        
        # 清理可能存在的旧测试目录
        result = ssh.execute_command(f"rm -rf {test_dir}")
        
        # 创建测试目录
        result = ssh.execute_command(f"mkdir -p {test_dir}")
        if result and result['exit_code'] != 0:
            print(f"[✗] Failed to create test directory: {result['error']}")
            sys.exit(1)
        
        # 创建测试文件
        result = ssh.execute_command(f"echo 'This is a test file for integrity check' > {test_file}")
        if result and result['exit_code'] != 0:
            print(f"[✗] Failed to create test file: {result['error']}")
            sys.exit(1)
        
        # 设置文件权限
        result = ssh.execute_command(f"chmod 644 {test_file}")
        print(f"    Created test directory: {test_dir}")
        print(f"    Created test file: {test_file}")
        print(f"    Set permissions: 644")
        
        # 创建更多测试文件，确保只有一个文件会被修改
        result = ssh.execute_command(f"echo 'Another test file' > {test_dir}/another_file.txt")
        result = ssh.execute_command(f"echo 'Third test file' > {test_dir}/third_file.txt")
        print(f"    Created additional test files for baseline")
        
        # 上传远程执行脚本
        print("\n[4/7] Uploading snapshot script to remote server...")
        remote_script = "/tmp/remote_snapshot.py"
        script_content = create_remote_script()
        
        # 创建临时文件
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tmp:
            tmp.write(script_content)
            tmp_path = tmp.name
        
        try:
            if not ssh.upload_file(tmp_path, remote_script):
                print("[✗] Failed to upload script")
                sys.exit(1)
            
            # 给脚本执行权限
            ssh.execute_command(f"chmod +x {remote_script}")
        finally:
            os.unlink(tmp_path)
        
        # 生成基线快照
        print("\n[5/7] Generating baseline snapshot...")
        baseline_snapshot = "/tmp/baseline_snapshot.json"
        
        result = ssh.execute_command(f"python3 {remote_script} {test_dir} {baseline_snapshot}")
        if result:
            print(f"    {result['output'].strip()}")
            if result['exit_code'] != 0:
                print(f"[✗] Failed to generate baseline snapshot: {result['error']}")
                sys.exit(1)
        
        # 下载基线快照到本地
        local_baseline = os.path.join(os.path.dirname(__file__), "baseline_snapshot.json")
        if not ssh.download_file(baseline_snapshot, local_baseline):
            print("[✗] Failed to download baseline snapshot")
            sys.exit(1)
        
        # 修改测试文件（随机选择一种修改方式）
        print("\n[6/7] Modifying test file...")
        import random
        modification_type = random.choice(['permissions', 'content'])
        
        if modification_type == 'permissions':
            print(f"    Changing permissions of {test_file} from 644 to 755")
            result = ssh.execute_command(f"chmod 755 {test_file}")
        else:
            print(f"    Appending content to {test_file}")
            result = ssh.execute_command(f"echo 'Malicious content added by attacker' >> {test_file}")
        
        # 验证修改
        if modification_type == 'permissions':
            result = ssh.execute_command(f"ls -la {test_file}")
            if result:
                print(f"    Current permissions: {result['output'].split()[0]}")
        else:
            result = ssh.execute_command(f"cat {test_file}")
            if result:
                print(f"    File content modified successfully")
        
        # 生成当前快照
        print("\n[7/7] Generating current snapshot and comparing...")
        current_snapshot = "/tmp/current_snapshot.json"
        
        result = ssh.execute_command(f"python3 {remote_script} {test_dir} {current_snapshot}")
        if result:
            print(f"    {result['output'].strip()}")
            if result['exit_code'] != 0:
                print(f"[✗] Failed to generate current snapshot: {result['error']}")
                sys.exit(1)
        
        # 下载当前快照到本地
        local_current = os.path.join(os.path.dirname(__file__), "current_snapshot.json")
        if not ssh.download_file(current_snapshot, local_current):
            print("[✗] Failed to download current snapshot")
            sys.exit(1)
        
        # 比较快照
        print("\n" + "="*70)
        print("COMPARING SNAPSHOTS")
        print("="*70)
        
        checker = FileIntegrityChecker()
        baseline = checker.load_snapshot(local_baseline)
        current = checker.load_snapshot(local_current)
        
        if not baseline or not current:
            print("[✗] Failed to load snapshots for comparison")
            sys.exit(1)
        
        result = checker.compare_snapshots(baseline, current)
        checker.print_comparison_result(result)
        
        # 验证测试结果
        total_changes = len(result.get('added', [])) + len(result.get('deleted', [])) + len(result.get('modified', []))
        modified_files = result.get('modified', [])
        
        print("\n" + "="*70)
        print("TEST VERIFICATION")
        print("="*70)
        
        # 检查是否只检测到一个文件变化
        if total_changes == 1 and len(modified_files) == 1:
            modified_path = modified_files[0]['path']
            if test_file in modified_path:
                print("\n[✓] TEST PASSED!")
                print(f"    - Correctly detected only 1 modified file")
                print(f"    - The modified file is: {modified_path}")
                
                if modification_type == 'permissions':
                    baseline_perm = modified_files[0]['baseline']['permissions']
                    current_perm = modified_files[0]['current']['permissions']
                    if baseline_perm != current_perm:
                        print(f"    - Correctly detected permission change: {baseline_perm} -> {current_perm}")
                else:
                    baseline_hash = modified_files[0]['baseline']['sha256']
                    current_hash = modified_files[0]['current']['sha256']
                    if baseline_hash != current_hash:
                        print(f"    - Correctly detected content change (SHA256 hash differs)")
                
                print("\n[✓] The file integrity checker is working correctly!")
                print("="*70 + "\n")
            else:
                print(f"\n[✗] TEST FAILED: Modified file is not the expected one")
                print(f"    Expected: {test_file}")
                print(f"    Detected: {modified_path}")
                sys.exit(1)
        else:
            print(f"\n[✗] TEST FAILED: Incorrect number of changes detected")
            print(f"    Expected: 1 modified file")
            print(f"    Detected: {total_changes} total changes")
            print(f"              {len(result.get('added', []))} added")
            print(f"              {len(result.get('deleted', []))} deleted")
            print(f"              {len(modified_files)} modified")
            sys.exit(1)
        
        # 清理临时文件
        print("\n[*] Cleaning up...")
        ssh.execute_command(f"rm -rf {test_dir}")
        ssh.execute_command(f"rm -f {remote_script} {baseline_snapshot} {current_snapshot}")
        print("    Remote test environment cleaned up")
        
    finally:
        ssh.close()


def main():
    parser = argparse.ArgumentParser(
        description='Lightweight file integrity checker similar to AIDE',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Generate baseline snapshot of /etc directory (local)
  python file_integrity.py generate --dir /etc --output baseline.json
  
  # Generate current snapshot (local)
  python file_integrity.py generate --dir /etc --output current.json
  
  # Compare baseline with current snapshot (local)
  python file_integrity.py compare --baseline baseline.json --current current.json
  
  # Run complete test on remote server via SSH (uses .env config)
  python file_integrity.py test
        '''
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Generate snapshot command
    generate_parser = subparsers.add_parser('generate', help='Generate file snapshot (local)')
    generate_parser.add_argument('--dir', required=True, help='Directory to scan')
    generate_parser.add_argument('--output', required=True, help='Output snapshot file')
    
    # Compare snapshots command
    compare_parser = subparsers.add_parser('compare', help='Compare two snapshots (local)')
    compare_parser.add_argument('--baseline', required=True, help='Baseline snapshot file')
    compare_parser.add_argument('--current', required=True, help='Current snapshot file')
    
    # Test on remote server command
    test_parser = subparsers.add_parser('test', help='Run complete test on remote server via SSH')
    
    args = parser.parse_args()
    
    if args.command == 'generate':
        # 本地生成快照
        checker = FileIntegrityChecker()
        snapshot = checker.generate_snapshot(args.dir, args.output)
        if snapshot:
            print(f"[✓] Snapshot generated successfully with {len(snapshot['files'])} files")
        else:
            print("[✗] Failed to generate snapshot")
            sys.exit(1)
    
    elif args.command == 'compare':
        # 本地比较快照
        checker = FileIntegrityChecker()
        baseline = checker.load_snapshot(args.baseline)
        current = checker.load_snapshot(args.current)
        
        if not baseline or not current:
            print("[✗] Failed to load snapshots")
            sys.exit(1)
        
        result = checker.compare_snapshots(baseline, current)
        checker.print_comparison_result(result)
        
        # 如果有变化，返回非零退出码
        total_changes = len(result.get('added', [])) + len(result.get('deleted', [])) + len(result.get('modified', []))
        if total_changes > 0:
            sys.exit(1)
    
    elif args.command == 'test':
        # 在远程服务器上运行完整测试
        run_remote_test()
    
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
