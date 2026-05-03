#!/usr/bin/env python3
import os
import sys
import json
import hashlib
import argparse
import stat
import tempfile
from datetime import datetime
from pathlib import Path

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
            permissions = stat.filemode(stat_info.st_mode)
            
            try:
                import pwd
                owner = pwd.getpwuid(stat_info.st_uid).pw_name
            except (ImportError, KeyError):
                owner = str(stat_info.st_uid)
            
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
        print(f"[*] Generating snapshot for directory: {directory}")
        
        if not os.path.isdir(directory):
            print(f"[✗] Error: {directory} is not a valid directory")
            return None
        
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
                file_info = self.get_file_info(file_path)
                if file_info:
                    snapshot["files"][file_path] = file_info
        
        if output_file:
            try:
                output_dir = os.path.dirname(output_file)
                if output_dir and not os.path.exists(output_dir):
                    os.makedirs(output_dir, exist_ok=True)
                
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(snapshot, f, ensure_ascii=False, indent=2)
                print(f"[✓] Snapshot saved to: {output_file}")
            except Exception as e:
                print(f"[✗] Error saving snapshot: {e}")
                return None
        
        return snapshot
    
    def load_snapshot(self, snapshot_file):
        """从文件加载快照"""
        try:
            with open(snapshot_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"[✗] Error loading snapshot: {e}")
            return None
    
    def compare_snapshots(self, baseline_snapshot, current_snapshot):
        """比较两个快照，找出差异"""
        if not baseline_snapshot or not current_snapshot:
            return None
        
        baseline_files = baseline_snapshot.get("files", {})
        current_files = current_snapshot.get("files", {})
        
        added = []
        deleted = []
        modified = []
        
        for file_path in current_files:
            if file_path not in baseline_files:
                added.append(file_path)
        
        for file_path in baseline_files:
            if file_path not in current_files:
                deleted.append(file_path)
        
        for file_path in baseline_files:
            if file_path in current_files:
                baseline_info = baseline_files[file_path]
                current_info = current_files[file_path]
                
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
            print("[!] No comparison result available")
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
                
                if baseline["permissions"] != current["permissions"]:
                    print(f"      - Permissions: {baseline['permissions']} -> {current['permissions']}")
                
                if baseline["owner"] != current["owner"]:
                    print(f"      - Owner: {baseline['owner']} -> {current['owner']}")
                
                if baseline["sha256"] != current["sha256"]:
                    if baseline["sha256"] and current["sha256"]:
                        print(f"      - SHA256: {baseline['sha256'][:16]}... -> {current['sha256'][:16]}...")
                    else:
                        print(f"      - SHA256: (unable to compare)")
        
        total_changes = len(added) + len(deleted) + len(modified)
        if total_changes == 0:
            print("\n[✓] No changes detected. All files are intact.")
        else:
            print(f"\n[!] Total changes detected: {total_changes}")
            print(f"    - Added: {len(added)}")
            print(f"    - Deleted: {len(deleted)}")
            print(f"    - Modified: {len(modified)}")
        
        print("="*70 + "\n")


class RemoteSSHManager:
    """远程SSH管理器，用于在远程主机上执行文件完整性检查"""
    
    WORK_DIR = "~/.file_integrity_checker"
    
    def __init__(self, host, port=22, username='root', password=None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.client = None
        self.sftp = None
        self.remote_work_dir = None
    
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
            
            # 创建远程工作目录
            self.remote_work_dir = self._expand_remote_path(self.WORK_DIR)
            self._ensure_remote_dir(self.remote_work_dir)
            
            print(f"[✓] Connected to {self.host}:{self.port} as {self.username}")
            print(f"[*] Remote working directory: {self.remote_work_dir}")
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
    
    def _expand_remote_path(self, path):
        """展开远程路径（如 ~ 到实际主目录）"""
        if path.startswith("~/") or path == "~":
            result = self.execute_command(f"echo {path}")
            if result and result['exit_code'] == 0:
                return result['output'].strip()
        return path
    
    def _ensure_remote_dir(self, remote_path):
        """确保远程目录存在"""
        result = self.execute_command(f"mkdir -p {remote_path}")
        return result and result['exit_code'] == 0
    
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
            local_dir = os.path.dirname(local_path)
            if local_dir and not os.path.exists(local_dir):
                os.makedirs(local_dir, exist_ok=True)
            
            self.sftp.get(remote_path, local_path)
            print(f"[✓] Downloaded {remote_path} -> {local_path}")
            return True
        except Exception as e:
            print(f"[✗] Failed to download file: {e}")
            return False
    
    def get_local_work_dir(self):
        """获取本地工作目录"""
        local_work_dir = os.path.join(str(Path.home()), ".file_integrity_checker")
        if not os.path.exists(local_work_dir):
            os.makedirs(local_work_dir, exist_ok=True)
        return local_work_dir
    
    def create_remote_snapshot_script(self):
        """创建要在远程服务器上执行的快照脚本"""
        script_content = '''#!/usr/bin/env python3
import os
import sys
import json
import hashlib
import stat
from datetime import datetime

def get_file_info(file_path):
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
        output_dir = os.path.dirname(output_file)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir, exist_ok=True)
        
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
    
    def remote_generate_snapshot(self, remote_dir, snapshot_name):
        """在远程服务器上生成快照并下载到本地"""
        print(f"\n[*] Generating snapshot on remote server...")
        print(f"    Directory: {remote_dir}")
        
        # 上传快照脚本
        remote_script = os.path.join(self.remote_work_dir, "remote_snapshot.py")
        script_content = self.create_remote_snapshot_script()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tmp:
            tmp.write(script_content)
            tmp_path = tmp.name
        
        try:
            if not self.upload_file(tmp_path, remote_script):
                return None
        finally:
            os.unlink(tmp_path)
        
        # 在远程服务器上执行快照生成
        remote_snapshot_path = os.path.join(self.remote_work_dir, snapshot_name)
        result = self.execute_command(f"python3 {remote_script} {remote_dir} {remote_snapshot_path}")
        
        if result:
            print(f"    {result['output'].strip()}")
            if result['exit_code'] != 0:
                print(f"[✗] Failed to generate remote snapshot: {result['error']}")
                return None
        
        # 下载快照到本地
        local_work_dir = self.get_local_work_dir()
        local_snapshot_path = os.path.join(local_work_dir, snapshot_name)
        
        if not self.download_file(remote_snapshot_path, local_snapshot_path):
            return None
        
        return local_snapshot_path
    
    def close(self):
        """关闭连接"""
        if self.sftp:
            self.sftp.close()
        if self.client:
            self.client.close()
            print(f"[✓] Connection to {self.host} closed")


def load_env_config(env_file='.env'):
    """从.env文件加载配置"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    env_path = os.path.join(script_dir, env_file)
    
    if not os.path.exists(env_path):
        env_path = env_file
    
    load_dotenv(env_path)
    
    config = {
        "host": os.getenv('host'),
        "password": os.getenv('password'),
        "port": int(os.getenv('port', 22)),
        "username": os.getenv('username', 'root')
    }
    
    if not config['host']:
        print("[✗] Error: 'host' is not set in .env file")
        return None
    
    if not config['password']:
        print("[✗] Error: 'password' is not set in .env file")
        return None
    
    return config


def cmd_generate(args):
    """本地生成快照命令"""
    checker = FileIntegrityChecker()
    snapshot = checker.generate_snapshot(args.dir, args.output)
    
    if snapshot:
        print(f"[✓] Snapshot generated successfully with {len(snapshot['files'])} files")
    else:
        print("[✗] Failed to generate snapshot")
        sys.exit(1)


def cmd_compare(args):
    """本地比较快照命令"""
    checker = FileIntegrityChecker()
    baseline = checker.load_snapshot(args.baseline)
    current = checker.load_snapshot(args.current)
    
    if not baseline or not current:
        print("[✗] Failed to load snapshots")
        sys.exit(1)
    
    result = checker.compare_snapshots(baseline, current)
    checker.print_comparison_result(result)
    
    total_changes = len(result.get('added', [])) + len(result.get('deleted', [])) + len(result.get('modified', []))
    if total_changes > 0:
        sys.exit(1)


def cmd_remote_generate(args):
    """远程生成快照命令"""
    config = load_env_config()
    if not config:
        sys.exit(1)
    
    ssh = RemoteSSHManager(
        host=config['host'],
        port=config['port'],
        username=config['username'],
        password=config['password']
    )
    
    if not ssh.connect():
        sys.exit(1)
    
    try:
        snapshot_name = args.output if args.output else f"remote_snapshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        local_snapshot = ssh.remote_generate_snapshot(args.dir, snapshot_name)
        
        if local_snapshot:
            print(f"\n[✓] Remote snapshot completed successfully!")
            print(f"    Local snapshot file: {local_snapshot}")
        else:
            print("[✗] Failed to generate remote snapshot")
            sys.exit(1)
    finally:
        ssh.close()


def cmd_remote_compare(args):
    """远程比较快照命令"""
    config = load_env_config()
    if not config:
        sys.exit(1)
    
    ssh = RemoteSSHManager(
        host=config['host'],
        port=config['port'],
        username=config['username'],
        password=config['password']
    )
    
    if not ssh.connect():
        sys.exit(1)
    
    try:
        # 生成当前快照
        current_snapshot_name = f"current_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        local_current = ssh.remote_generate_snapshot(args.dir, current_snapshot_name)
        
        if not local_current:
            print("[✗] Failed to generate current snapshot")
            sys.exit(1)
        
        # 比较快照
        print("\n" + "="*70)
        print("COMPARING SNAPSHOTS")
        print("="*70)
        
        checker = FileIntegrityChecker()
        baseline = checker.load_snapshot(args.baseline)
        current = checker.load_snapshot(local_current)
        
        if not baseline or not current:
            print("[✗] Failed to load snapshots for comparison")
            sys.exit(1)
        
        result = checker.compare_snapshots(baseline, current)
        checker.print_comparison_result(result)
        
        total_changes = len(result.get('added', [])) + len(result.get('deleted', [])) + len(result.get('modified', []))
        if total_changes > 0:
            sys.exit(1)
    finally:
        ssh.close()


def cmd_remote_test(args):
    """远程测试命令（可复现）"""
    config = load_env_config()
    if not config:
        sys.exit(1)
    
    print("\n" + "="*70)
    print("FILE INTEGRITY CHECKER - REMOTE TEST (REPRODUCIBLE)")
    print("="*70)
    print(f"[*] Test mode: {args.modification}")
    
    ssh = RemoteSSHManager(
        host=config['host'],
        port=config['port'],
        username=config['username'],
        password=config['password']
    )
    
    if not ssh.connect():
        sys.exit(1)
    
    try:
        # 步骤1：设置测试环境
        print("\n[Step 1] Setting up test environment on remote server...")
        
        test_dir = os.path.join(ssh.remote_work_dir, "test_data")
        test_file = os.path.join(test_dir, "test_file.txt")
        
        # 清理旧的测试目录
        ssh.execute_command(f"rm -rf {test_dir}")
        
        # 创建测试目录
        ssh.execute_command(f"mkdir -p {test_dir}")
        
        # 创建测试文件
        ssh.execute_command(f"echo 'This is a test file for integrity check' > {test_file}")
        ssh.execute_command(f"chmod 644 {test_file}")
        
        # 创建额外的测试文件（这些文件不会被修改）
        ssh.execute_command(f"echo 'Another test file' > {test_dir}/another_file.txt")
        ssh.execute_command(f"echo 'Third test file' > {test_dir}/third_file.txt")
        
        print(f"    Test directory: {test_dir}")
        print(f"    Test files created: 3")
        print(f"    Target file for modification: {test_file}")
        print(f"    Initial permissions: 644")
        
        # 步骤2：生成基线快照
        print("\n[Step 2] Generating baseline snapshot...")
        baseline_snapshot_name = "test_baseline.json"
        local_baseline = ssh.remote_generate_snapshot(test_dir, baseline_snapshot_name)
        
        if not local_baseline:
            print("[✗] Failed to generate baseline snapshot")
            sys.exit(1)
        
        # 步骤3：修改测试文件（可复现的固定行为）
        print(f"\n[Step 3] Modifying test file (mode: {args.modification})...")
        
        if args.modification == 'permissions':
            print(f"    Changing permissions from 644 to 755")
            ssh.execute_command(f"chmod 755 {test_file}")
            
            # 验证修改
            result = ssh.execute_command(f"ls -la {test_file}")
            if result and result['exit_code'] == 0:
                parts = result['output'].strip().split()
                if len(parts) > 0:
                    print(f"    Current permissions: {parts[0]}")
        
        else:  # content
            print(f"    Appending content to file")
            ssh.execute_command(f"echo 'Malicious content added by attacker' >> {test_file}")
            
            # 验证修改
            result = ssh.execute_command(f"cat {test_file}")
            if result and result['exit_code'] == 0:
                print(f"    File content modified successfully")
        
        # 步骤4：生成当前快照
        print("\n[Step 4] Generating current snapshot...")
        current_snapshot_name = "test_current.json"
        local_current = ssh.remote_generate_snapshot(test_dir, current_snapshot_name)
        
        if not local_current:
            print("[✗] Failed to generate current snapshot")
            sys.exit(1)
        
        # 步骤5：比较快照
        print("\n" + "="*70)
        print("COMPARING SNAPSHOTS")
        print("="*70)
        
        checker = FileIntegrityChecker()
        baseline = checker.load_snapshot(local_baseline)
        current = checker.load_snapshot(local_current)
        
        if not baseline or not current:
            print("[✗] Failed to load snapshots for comparison")
            sys.exit(1)
        
        comparison_result = checker.compare_snapshots(baseline, current)
        checker.print_comparison_result(comparison_result)
        
        # 步骤6：验证测试结果
        print("\n" + "="*70)
        print("TEST VERIFICATION")
        print("="*70)
        
        total_changes = len(comparison_result.get('added', [])) + len(comparison_result.get('deleted', [])) + len(comparison_result.get('modified', []))
        modified_files = comparison_result.get('modified', [])
        
        test_passed = False
        
        if total_changes == 1 and len(modified_files) == 1:
            modified_path = modified_files[0]['path']
            
            # 检查是否是我们修改的文件
            expected_filename = os.path.basename(test_file)
            actual_filename = os.path.basename(modified_path)
            
            if expected_filename == actual_filename:
                print("\n[✓] TEST PASSED!")
                print(f"    - Correctly detected only 1 modified file")
                print(f"    - Modified file: {modified_path}")
                
                # 验证具体的修改类型
                if args.modification == 'permissions':
                    baseline_perm = modified_files[0]['baseline']['permissions']
                    current_perm = modified_files[0]['current']['permissions']
                    if baseline_perm != current_perm:
                        print(f"    - Correctly detected permission change: {baseline_perm} -> {current_perm}")
                        test_passed = True
                else:  # content
                    baseline_hash = modified_files[0]['baseline']['sha256']
                    current_hash = modified_files[0]['current']['sha256']
                    if baseline_hash != current_hash:
                        print(f"    - Correctly detected content change (SHA256 hash differs)")
                        test_passed = True
            else:
                print(f"\n[✗] TEST FAILED: Modified file is not the expected one")
                print(f"    Expected: {test_file}")
                print(f"    Detected: {modified_path}")
        else:
            print(f"\n[✗] TEST FAILED: Incorrect number of changes detected")
            print(f"    Expected: 1 modified file")
            print(f"    Detected: {total_changes} total changes")
            print(f"              {len(comparison_result.get('added', []))} added")
            print(f"              {len(comparison_result.get('deleted', []))} deleted")
            print(f"              {len(modified_files)} modified")
        
        if test_passed:
            print("\n[✓] The file integrity checker is working correctly!")
            print("="*70 + "\n")
        else:
            print("="*70 + "\n")
            sys.exit(1)
        
        # 清理测试文件
        print("\n[*] Cleaning up test environment...")
        ssh.execute_command(f"rm -rf {test_dir}")
        print("    Test environment cleaned up")
        
    finally:
        ssh.close()


def main():
    parser = argparse.ArgumentParser(
        description='Lightweight file integrity checker similar to AIDE',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Local Commands:
  python file_integrity.py generate --dir /etc --output baseline.json
  python file_integrity.py compare --baseline baseline.json --current current.json

Remote Commands (uses .env config):
  python file_integrity.py remote-generate --dir /etc --output my_snapshot.json
  python file_integrity.py remote-compare --dir /etc --baseline baseline.json
  python file_integrity.py remote-test --modification permissions
  python file_integrity.py remote-test --modification content

Environment Config (.env file):
  host=your_server_ip
  port=22
  username=your_username
  password=your_password
        '''
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # 本地生成快照
    generate_parser = subparsers.add_parser('generate', help='Generate file snapshot (local)')
    generate_parser.add_argument('--dir', required=True, help='Directory to scan')
    generate_parser.add_argument('--output', required=True, help='Output snapshot file')
    generate_parser.set_defaults(func=cmd_generate)
    
    # 本地比较快照
    compare_parser = subparsers.add_parser('compare', help='Compare two snapshots (local)')
    compare_parser.add_argument('--baseline', required=True, help='Baseline snapshot file')
    compare_parser.add_argument('--current', required=True, help='Current snapshot file')
    compare_parser.set_defaults(func=cmd_compare)
    
    # 远程生成快照
    remote_gen_parser = subparsers.add_parser('remote-generate', help='Generate snapshot on remote server')
    remote_gen_parser.add_argument('--dir', required=True, help='Directory to scan on remote server')
    remote_gen_parser.add_argument('--output', help='Output snapshot filename (default: auto-generated)')
    remote_gen_parser.set_defaults(func=cmd_remote_generate)
    
    # 远程比较快照
    remote_cmp_parser = subparsers.add_parser('remote-compare', help='Compare baseline with current remote state')
    remote_cmp_parser.add_argument('--dir', required=True, help='Directory to scan on remote server')
    remote_cmp_parser.add_argument('--baseline', required=True, help='Baseline snapshot file (local)')
    remote_cmp_parser.set_defaults(func=cmd_remote_compare)
    
    # 远程测试
    remote_test_parser = subparsers.add_parser('remote-test', help='Run reproducible test on remote server')
    remote_test_parser.add_argument(
        '--modification', 
        choices=['permissions', 'content'], 
        default='content',
        help='Type of modification to test (default: content)'
    )
    remote_test_parser.set_defaults(func=cmd_remote_test)
    
    args = parser.parse_args()
    
    if hasattr(args, 'func'):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
