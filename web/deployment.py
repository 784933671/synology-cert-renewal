"""群晖原生监督进程：先应用访问策略，再启动 Docker 管理服务。"""
import argparse
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

if __package__:
    from .access_policy import read_policy, initialize_policy, write_policy, write_applied
    from .network_guard import NetworkGuard, GuardError, validate_network
    from .tls_sync import sync_tls, validate_cached_tls, TLSBusy
    from . import monitor as health_monitor
    from .container_project import load_project, project_compose
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from access_policy import read_policy, initialize_policy, write_policy, write_applied
    from network_guard import NetworkGuard, GuardError, validate_network
    from tls_sync import sync_tls, validate_cached_tls, TLSBusy
    import monitor as health_monitor
    from container_project import load_project, project_compose

CONTAINER = 'synology-cert-web'
MANAGED_LABEL = 'io.github.784933671.certweb.managed'
DEFAULT_CONFIG = Path('/usr/local/share/synology-cert-web/deployment.json')
START_STABLE_SECONDS = 60
PROJECT_BOOT_SECONDS = 30 * 60
PROJECT_HEALTH_GRACE = 120
FIREWALL_PAUSE_SECONDS = 30
STARTUP_CHECK_RETRY_SECONDS = 60
SCHEDULE_SYNC_SECONDS = 60
SCHEDULE_SYNC_TIMEOUT = 120
FIREWALL_REASONS = {
    'entry_order_unknown': 'DSM 防火墙入口顺序不符合预期',
    'jump_missing': '管理端口的保护跳转缺失',
    'jump_reordered': '管理端口的保护跳转顺序变化',
    'reference_mismatch': '专用保护链的引用不符合预期',
    'chain_mismatch': '专用保护链规则不符合预期',
    'query_failed': '无法读取防火墙规则',
}


def firewall_diagnostic(value):
    fields = {'version', 'reason', 'family', 'hook', 'jump_position', 'reference_count',
              'chain_exists', 'fingerprints'}
    if (not isinstance(value, dict) or set(value) != fields
            or type(value['version']) is not int or value['version'] != 1
            or not isinstance(value['reason'], str) or value['reason'] not in FIREWALL_REASONS
            or type(value['family']) is not int or value['family'] not in (4, 6)
            or not isinstance(value['hook'], str) or value['hook'] not in ('INPUT', 'INPUT_FIREWALL', 'unknown')
            or type(value['jump_position']) is not int or not -1 <= value['jump_position'] <= 1000000
            or type(value['reference_count']) is not int or not 0 <= value['reference_count'] <= 1000000
            or type(value['chain_exists']) is not bool):
        return None
    fingerprints = value['fingerprints']
    if (not isinstance(fingerprints, dict)
            or set(fingerprints) != {'entry', 'hook', 'owned_chain', 'references', 'expected'}
            or any(not isinstance(item, str) or not re.fullmatch(r'[0-9a-f]{64}', item)
                   for item in fingerprints.values())):
        return None
    return dict(value, fingerprints=dict(fingerprints))


def private_json(path, value):
    temporary = path.with_name(path.name + '.new')
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(value, handle, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(str(temporary), str(path))


def load_config(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('缺少部署配置')
    metadata = path.stat()
    if metadata.st_uid != 0 or metadata.st_mode & 0o077:
        raise ValueError('部署配置必须仅 root 可读写')
    config = json.loads(path.read_text())
    expected = {'home', 'native_home', 'bind', 'networks', 'denied', 'port', 'origin'}
    if set(config) - {'task_id'} != expected:
        raise ValueError('部署配置字段不正确')
    validate_network(config['bind'], config['networks'], config['denied'], config['port'])
    for key in ('home', 'native_home'):
        item = Path(config[key])
        if not item.is_absolute() or str(item) != str(item.resolve()) or not item.is_dir():
            raise ValueError('部署目录无效')
        if item.stat().st_uid != 0 or item.stat().st_mode & 0o022:
            raise ValueError('部署目录不可由非 root 用户写入')
    config['task_id'] = validate_task_id(config.get('task_id', 7))
    config['authority'], config['hostname'] = validate_origin(config['origin'], config['port'])
    return config


def validate_task_id(value):
    if type(value) is not int or not 1 <= value <= 2147483647:
        raise ValueError('任务 ID 必须是正整数')
    return value


def validate_origin(value, port):
    origin = urlsplit(value)
    if origin.scheme != 'https' or not origin.hostname or origin.port != port or origin.path or origin.query or origin.fragment or origin.username:
        raise ValueError('必须使用明确的 HTTPS 管理域名')
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', origin.hostname):
        raise ValueError('管理域名格式无效')
    try:
        ipaddress.ip_address(origin.hostname)
    except ValueError:
        pass
    else:
        raise ValueError('管理入口使用证书覆盖的域名，不使用 IP')
    return origin.netloc, origin.hostname


class Deployment:
    def __init__(self, config, config_path, clock=None):
        self.config, self.config_path = config, Path(config_path)
        self.home = Path(config['home'])
        self.code = self.home / 'code'
        self.project = load_project(self.home)
        self.project_boot = None
        self.compose_project = 'synology-cert-web'
        self.project_granted = False
        self.granted_instance = None
        self.clear_pause()
        self.policy_fault = None
        self.start_target = None
        self.pending_stop = None
        self.unhealthy_since = None
        self.access_path = self.home / 'access/access.json'
        self.guard = NetworkGuard(config['bind'], config['networks'], config['denied'], config['port'])
        self.bridge = None
        self.monitor = None
        self.monitor_started_at = None
        self.startup_check = None
        self.startup_requested_generation = None
        self.startup_container_generation = None
        self.startup_generation = None
        self.startup_attempted_at = None
        self.startup_done = False
        self.startup_terminating_at = None
        self.startup_killed = False
        self.startup_message = None
        self.schedule_sync = None
        self.schedule_attempted_at = None
        self.schedule_terminating_at = None
        self.schedule_killed = False
        self.stopping = False
        self.last_message = None
        self.started = False
        self.last_container = None
        self.clock = clock or time.monotonic
        self.ready_since = None
        self.last_policy = None
        self.phase = 'initializing'
        self.health = {}
        self.observed_container = None
        self.env = dict(os.environ, PATH='/usr/syno/sbin:/usr/syno/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin')

    def command(self, args, timeout=40):
        result = subprocess.run(args, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError('管理服务操作未完成')
        return result.stdout

    def compose(self, *args):
        if self.project:
            return self.command(project_compose(self.home, self.project, *args), timeout=90)
        return self.command(['/usr/local/bin/docker', 'compose', '--project-name', self.compose_project, '--env-file', str(self.home / 'deployment.env'), '-f', str(self.code / 'compose.yaml')] + list(args), timeout=90)

    def project_ready(self, ready):
        if not self.project:
            return
        if not ready:
            self.project_granted = False
            self.granted_instance = None
            self.resume_after = None
        path = self.home / 'bridge/project-ready.json'
        descriptor, temporary = tempfile.mkstemp(prefix='.project-ready-', dir=str(path.parent))
        try:
            with os.fdopen(descriptor, 'w') as handle:
                os.fchown(handle.fileno(), 0, 10100)
                os.fchmod(handle.fileno(), 0o640)
                json.dump({'version': 1, 'ready': ready, 'expires_at': time.time() + 25}, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, str(path))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def prepare_project_boot(self):
        self.project_boot = None
        if not self.project:
            return
        try:
            uptime = float(Path('/proc/uptime').read_text().split()[0])
            if not 0 <= uptime < PROJECT_BOOT_SECONDS:
                return
            boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot_id):
                raise ValueError('无法识别的开机标识')
            previous = health_monitor.read_json(self.home / 'project-boot.json', {}, os.geteuid())
            if not isinstance(previous, dict) or previous and not isinstance(previous.get('boot_id'), str):
                raise ValueError('无法识别的项目开机记录')
        except (OSError, ValueError, IndexError):
            self.report('waiting', '无法核对开机记录，等待从 Container Manager 项目启动。')
            return
        if previous.get('boot_id') != boot_id:
            self.project_boot = (boot_id, self.clock() + PROJECT_BOOT_SECONDS - uptime)

    def finish_project_boot(self):
        if self.project_boot is None:
            return
        boot_id, _ = self.project_boot
        self.project_boot = None
        try:
            health_monitor.write_json(self.home / 'project-boot.json', {'boot_id': boot_id}, os.geteuid())
        except (OSError, ValueError):
            self.report('running', '项目已运行，写入本次开机记录失败。')

    def poll_interval(self):
        # 保留 25 秒租约，已授权项目更早开始下一轮校验。
        return 5 if self.project and self.project_granted and self.started else 10

    def container(self):
        result = subprocess.run(['/usr/local/bin/docker', 'inspect', CONTAINER], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=15)
        if result.returncode:
            self.command(['/usr/local/bin/docker', 'info', '--format', '{{.ServerVersion}}'], timeout=15)
            return None
        items = json.loads(result.stdout)
        if (not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict)
                or not isinstance(items[0].get('Config'), dict)
                or not isinstance(items[0]['Config'].get('Labels'), dict)
                or not isinstance(items[0].get('State', {}), dict)):
            raise RuntimeError('Docker 容器状态无效')
        item = items[0]
        labels = item['Config']['Labels']
        if labels.get(MANAGED_LABEL) != 'true':
            raise RuntimeError('同名容器不属于本服务')
        if self.project:
            if (labels.get('com.docker.compose.project') != self.project['name']
                    or labels.get('com.docker.compose.service') != 'certweb'):
                raise RuntimeError('管理容器属于其他项目，请核对 Container Manager 项目名称')
        else:
            name = labels.get('com.docker.compose.project')
            if name is not None:
                if (not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', name)
                        or labels.get('com.docker.compose.service') != 'certweb'):
                    raise RuntimeError('现有容器的 Compose 项目归属无效')
                # 首次升级也沿用已有 DSM 项目名，避免同名容器冲突。
                self.compose_project = name
        self.last_container = item
        return item

    def stop_container(self):
        self.clear_pause()
        target = current = None
        try:
            self.project_ready(False)
        except OSError:
            # 就绪文件写入失败也必须继续执行容器停服。
            self.project_granted = False
        try:
            container = self.container()
            if (container and container.get('State', {}).get('Running')
                    and (self.start_target is None or container.get('Id') == self.start_target)):
                target = container
                identifier = target.get('Id', '')
                name = identifier if isinstance(identifier, str) and re.fullmatch(r'[a-f0-9]{64}', identifier) else CONTAINER
                self.command(['/usr/local/bin/docker', 'stop', '-t', '20', name], timeout=30)
                current = self.container()
                if current and current.get('Id') == target.get('Id') and current.get('State', {}).get('Running'):
                    raise RuntimeError('管理容器仍在运行')
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            # Docker 返回超时并不表示 stop 没有生效。先核验同一代实例，避免误杀新进程。
            if target and self.project:
                try:
                    current = self.container()
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    current = None
            if not current or (current['State'].get('Running') and self.same_generation(target, current)):
                if self.start_target and (self.last_container or {}).get('Id') != self.start_target:
                    raise RuntimeError('项目实例已变更，取消停止操作')
                if not self.emergency_stop():
                    raise RuntimeError('无法确认管理容器已关闭')
                if target and self.project:
                    # 紧急停止已确认，但 Docker 可能还不可用。仅在本进程保留待核对的启动代。
                    try:
                        current = self.container()
                    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                        current = None
                    if not current:
                        if self.phase != 'shutdown' and self.project_uses_readiness_gate(target):
                            self.pending_stop = self.project_instance(target)
                            if self.pending_stop:
                                attempts = self.project_record().get('attempts', 0)
                                self.save_project_status('failed', self.pending_stop, attempts)
                        raise RuntimeError('等待 Docker 确认保护停机的容器身份')
                    if current['State'].get('Running') and self.same_generation(target, current):
                        raise RuntimeError('管理容器仍在运行')
        self.started = False
        self.ready_since = None
        if (target and current and self.same_generation(target, current)
                and current['State'].get('Running') is False and not current['State'].get('Restarting')):
            return current
        return None

    @staticmethod
    def same_generation(before, after):
        return (before.get('Id') == after.get('Id')
                and before['State'].get('StartedAt') == after['State'].get('StartedAt'))

    @staticmethod
    def project_instance(item, *, start_only=False):
        """同一容器再次启停后，旧的保护停机记录也应失效。"""
        state = (item or {}).get('State', {})
        identifier = (item or {}).get('Id')
        started = state.get('StartedAt')
        finished = '' if start_only or state.get('Running') else state.get('FinishedAt')
        if (not isinstance(identifier, str) or not re.fullmatch(r'[a-f0-9]{64}', identifier)
                or not isinstance(started, str) or not started or not isinstance(finished, str)
                or not start_only and not state.get('Running') and not finished):
            return None
        return hashlib.sha256(json.dumps([identifier, started, finished]).encode()).hexdigest()

    def project_record(self):
        try:
            return health_monitor.project_service(self.home, os.geteuid())
        except (OSError, ValueError):
            # 记录不可核验时不能靠猜测启动项目。
            self.project_boot = None
            return {}

    def save_project_status(self, status, instance, attempts=0, cause=None, *, preserve_cause=False):
        record = {'version': 1, 'status': status, 'instance': instance, 'attempts': attempts}
        # 原项目记录用于决定能否自动启动，诊断信息独立保存，不改变升级回滚契约。
        if status in ('failed', 'protected') and not preserve_cause:
            try:
                health_monitor.write_json(self.home / 'project-cause.json',
                    {'instance': instance, 'cause': cause or self.policy_fault or self.phase}, os.geteuid())
            except (OSError, ValueError):
                pass
        try:
            health_monitor.write_json(self.home / 'project-service.json', record, os.geteuid())
            return True
        except (OSError, ValueError):
            self.report('waiting', '无法保存管理服务状态，暂停自动恢复，请检查存储权限。')
            return False

    def protective_stop(self):
        stopped = self.stop_container()
        if self.project and isinstance(stopped, dict) and self.project_uses_readiness_gate(stopped):
            instance = self.project_instance(stopped)
            if instance:
                self.record_protective_stop(instance)

    def record_protective_stop(self, instance):
        self.pending_stop = None
        self.unhealthy_since = None
        previous = self.project_record()
        attempts = previous.get('attempts', 0) if previous.get('status') in ('protected', 'failed') else 0
        status = 'failed' if attempts >= health_monitor.PROJECT_RETRIES else 'protected'
        self.save_project_status(status, instance, attempts)

    def observe_project(self, item, running):
        """只恢复已确认由本服务停止的同一实例。外部停止、换容器均取消旧授权。"""
        if running:
            self.pending_stop = None
            return None
        instance = self.project_instance(item)
        if not instance:
            return None
        if self.pending_stop:
            if (self.project_instance(item, start_only=True) == self.pending_stop
                    and item['State'].get('Running') is False and not item['State'].get('Restarting')
                    and self.project_uses_readiness_gate(item)):
                self.record_protective_stop(instance)
            self.pending_stop = None
        previous = self.project_record()
        if previous.get('instance') == instance:
            if previous['status'] in ('protected', 'failed', 'manual'):
                if previous['status'] != 'protected':
                    self.project_boot = None
                return previous if previous['status'] == 'protected' else None
        if self.project_boot and not self.started and previous.get('status') not in ('manual', 'protected', 'failed'):
            if self.clock() < self.project_boot[1]:
                return {'status': 'boot', 'instance': instance, 'attempts': 0}
            self.project_boot = None
            self.save_project_status('failed', instance)
            return None
        self.unhealthy_since = None
        self.project_boot = None
        state = item['State']
        abnormal = state.get('OOMKilled') is True or state.get('ExitCode') not in (None, 0, 143)
        self.save_project_status('failed' if abnormal else 'manual', instance,
                                 cause='oom' if state.get('OOMKilled') is True else 'exit')
        return None

    def recover_project(self, record):
        self.phase = 'start'
        attempt = record['attempts'] + 1
        boot = record['status'] == 'boot'
        if attempt > health_monitor.PROJECT_RETRIES or self.stopping:
            return False
        if not self.report('starting', '开机启动条件已稳定，正在启动现有 Container Manager 项目。' if boot
                           else '保护停机后环境已稳定，正在恢复原 Container Manager 项目。'):
            self.project_ready(False)
            return False
        item = self.container()
        if (self.stopping or self.project_instance(item) != record['instance'] or item['State'].get('Running') is not False
                or not self.project_uses_readiness_gate(item) or item['State'].get('Restarting')):
            self.project_boot = None
            self.project_ready(False)
            self.ready_since = None
            return False
        status = 'failed' if attempt == health_monitor.PROJECT_RETRIES else 'protected'
        if not boot and not self.save_project_status(status, record['instance'], attempt,
                                                    preserve_cause=status == 'protected'):
            self.project_ready(False)
            self.ready_since = None
            return False
        # Compose 按服务名定位可能选中刚换上的同名容器。启动和异常清理均绑定核验过的 ID。
        self.start_target = item['Id']
        try:
            self.command(['/usr/local/bin/docker', 'start', self.start_target], timeout=90)
            self.observed_container = self.container()
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.TimeoutExpired):
            if boot:
                self.save_project_status(status, record['instance'], attempt)
            raise
        state = (self.observed_container or {}).get('State', {})
        if (not state.get('Running') or state.get('Restarting')
                or self.observed_container.get('Id') != item.get('Id')
                or not self.project_uses_readiness_gate(self.observed_container)):
            exited = self.project_instance(self.observed_container)
            if (exited and exited != record['instance'] and not state.get('Running')
                    and self.observed_container.get('Id') == item.get('Id')):
                self.save_project_status('failed', exited, attempt)
            elif boot:
                self.save_project_status(status, record['instance'], attempt)
            raise RuntimeError('项目启动未确认')
        self.started = True
        self.report('running', '原项目已启动，等待 HTTPS 健康检查。')
        return True

    def clear_pause(self):
        self.paused_instance = self.entry_unknown_since = self.resume_after = None

    def fresh_https_probe(self, health):
        # Docker 的 healthy 可跨过短暂停服保留，须确认重新授权后有新的成功探测。
        if self.resume_after is None:
            return False
        try:
            probe = health['Log'][-1]
            return (probe['ExitCode'] == 0
                    and self.resume_after <= health_monitor.timestamp(probe['Start']) <= time.time())
        except (KeyError, IndexError, TypeError, ValueError, OverflowError, OSError):
            return False

    def check_project_health(self):
        item = self.observed_container
        instance = self.project_instance(item)
        if item and not item['State'].get('Running'):
            return
        previous = self.project_record()
        if not instance:
            if previous.get('status') != 'healthy':
                return
            instance = previous['instance']
        health = (item or {}).get('State', {}).get('Health') or {}
        if (self.project_granted and isinstance(health, dict) and health.get('Status') == 'healthy'
                and (not self.paused_instance or self.fresh_https_probe(health))):
            if self.paused_instance:
                self.report('repaired', '原容器的管理 HTTPS 已通过新的健康检查，服务已恢复。')
            self.clear_pause()
            self.unhealthy_since = None
            status = 'healthy'
        else:
            if self.unhealthy_since is None:
                self.unhealthy_since = self.clock()
            grace = health_monitor.SERVICE_GRACE if self.paused_instance else PROJECT_HEALTH_GRACE
            if self.clock() - self.unhealthy_since < grace:
                return
            status = 'failed'
        if previous.get('instance') != instance or previous.get('status') != status:
            self.save_project_status(status, instance, 0 if status == 'healthy' else previous.get('attempts', 0),
                                     cause='entry_order_unknown' if self.paused_instance else 'health')

    def emergency_stop(self):
        item = self.last_container or {}
        pid, identifier = item.get('State', {}).get('Pid'), item.get('Id', '')
        if type(pid) is not int or pid <= 1 or not re.fullmatch(r'[a-f0-9]{64}', identifier):
            return False
        def matches():
            try:
                return identifier in Path('/proc/{}/cgroup'.format(pid)).read_text()
            except FileNotFoundError:
                return False
        if not matches():
            return not Path('/proc/{}'.format(pid)).exists()
        # 只在 PID 的 cgroup 仍属于已核验的本应用容器时终止其 PID 1。
        os.kill(pid, signal.SIGTERM)
        for _ in range(20):
            if not matches():
                return True
            time.sleep(0.1)
        if matches():
            os.kill(pid, signal.SIGKILL)
        for _ in range(20):
            if not matches():
                return True
            time.sleep(0.1)
        return False

    def log(self, status, message):
        if message != self.last_message:
            print(time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + message, flush=True)
            self.last_message = message
        private_json(self.home / 'deployment-state.json', {'status': status, 'stage': self.phase, 'message': message, 'at': time.time(), 'pid': os.getpid()})
        self.record_event(status, message)

    def record_event(self, status, message):
        """仅保存监督程序固定文案；真实升级锁与事务共同证明维护原因。"""
        uid = os.geteuid()
        try:
            with health_monitor.locked(self.home / 'deployment-events.lock', uid):
                path = self.home / 'deployment-events.json'
                previous = health_monitor.read_json(path, {'version': 1, 'items': []}, uid)
                if (not isinstance(previous, dict) or previous.get('version') != 1
                        or not isinstance(previous.get('items'), list) or len(previous['items']) > 100):
                    return
                items = previous['items']
                if any(not isinstance(item, dict) or set(item) != {'at', 'category', 'status', 'stage', 'message'}
                       or any(not isinstance(value, str) or len(value) > 1000 for value in item.values()) for item in items):
                    return
                if items and (items[0].get('status'), items[0].get('stage'), items[0].get('message')) == (status, self.phase, message):
                    return
                category = ('recovery' if self.phase in ('policy', 'running') and status == 'repaired'
                            else 'fault' if status == 'blocked' or (self.phase in ('docker', 'bridge', 'policy') and status in ('waiting', 'stopping'))
                            else 'recovery' if status == 'running' and items and any(item.get('category') == 'fault' for item in items[:5])
                            else 'info')
                try:
                    journal = health_monitor.read_json(self.home / 'upgrade-state.json', {}, uid)
                except (OSError, ValueError):
                    journal = {}
                if (self.phase == 'shutdown' and status in ('stopping', 'stopped') and isinstance(journal, dict)
                        and journal.get('version') == 1 and isinstance(journal.get('work'), str)
                        and re.fullmatch(r'upgrade-[0-9a-f]{32}', journal['work'])
                        and journal.get('phase') in ('prepared', 'switching', 'starting')
                        and os.path.lexists(self.home / 'upgrade.lock')
                        and health_monitor.lock_busy(self.home / 'upgrade.lock', uid)):
                    category = 'maintenance'
                event = {'at': health_monitor.utc(), 'category': category, 'status': status,
                         'stage': self.phase, 'message': message}
                health_monitor.write_json(path, {'version': 1, 'items': [event] + items[:99]}, uid)
        except (OSError, ValueError, TypeError, KeyError):
            pass

    def start_monitor(self):
        if self.stopping or (self.monitor is not None and self.monitor.poll() is None):
            return
        script = self.code / 'monitor.py'
        if script.is_symlink() or not script.is_file():
            return
        current = self.clock()
        if self.monitor_started_at is not None and 0 <= current - self.monitor_started_at < 60:
            return
        self.monitor_started_at = current
        try:
            self.monitor = subprocess.Popen([sys.executable, '-I', str(script),
                '--native-home', self.config['native_home'], '--web-home', str(self.home),
                '--task-id', str(self.config.get('task_id', 7)), '--parent-pid', str(os.getpid())],
                env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            self.monitor = None

    def stop_monitor(self):
        if self.monitor is not None and self.monitor.poll() is None:
            self.monitor.terminate()
            try:
                self.monitor.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.monitor.kill()
                self.monitor.wait(timeout=5)

    def startup_notice(self, message):
        if message != self.startup_message:
            try:
                print(time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + message, flush=True)
                self.startup_message = message
            except OSError:
                pass

    def start_startup_check(self):
        """启动补检独立于 HTTPS；同步启动只建基线，项目稍后启动或真正重启才再检查。"""
        if self.stopping or self.startup_requested_generation is None:
            return
        item = self.observed_container
        state = item.get('State', {}) if isinstance(item, dict) else {}
        identifier = item.get('Id') if isinstance(item, dict) else None
        began = state.get('StartedAt') if isinstance(state, dict) else None
        container_generation = ((identifier, began) if isinstance(identifier, str)
                                and re.fullmatch(r'[a-f0-9]{64}', identifier)
                                and isinstance(began, str) and len(began) <= 64
                                and state.get('Running') is True and not state.get('Restarting') else None)
        if container_generation is not None:
            if ((self.startup_container_generation is not None and container_generation != self.startup_container_generation)
                    or (self.project and self.startup_container_generation is None and self.startup_done)):
                self.startup_requested_generation = container_generation
            self.startup_container_generation = container_generation
        generation = self.startup_requested_generation
        current = self.clock()
        try:
            if self.startup_check is not None:
                result = self.startup_check.poll()
                if result is None:
                    if generation != self.startup_generation:
                        if self.startup_terminating_at is None:
                            self.startup_check.terminate()
                            self.startup_terminating_at = current
                        elif not self.startup_killed and current - self.startup_terminating_at >= 5:
                            self.startup_check.kill()
                            self.startup_killed = True
                    return
                self.startup_check = None
                if self.startup_terminating_at is None:
                    self.startup_done = result != 75
                    self.startup_notice('本次启动检查已处理，本启动代不再重复触发。' if result == 0 else
                                        '启动检查等待原任务启用或当前执行完成。' if result == 75 else
                                        '启动检查未完成，请检查私有启动检查记录；每日续期任务保持原计划。')
            if generation != self.startup_generation:
                self.startup_generation = generation
                self.startup_attempted_at = None
                self.startup_done = False
                self.startup_terminating_at = None
                self.startup_killed = False
            if self.startup_done:
                return
            if self.schedule_sync is not None and self.schedule_sync.poll() is None:
                return
            if (self.startup_attempted_at is not None
                    and 0 <= current - self.startup_attempted_at < STARTUP_CHECK_RETRY_SECONDS):
                return
            self.startup_attempted_at = current
            script = self.code / 'startup_check.py'
            info = script.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError('启动检查程序权限无效')
            self.startup_check = subprocess.Popen([sys.executable, '-I', str(script),
                '--native-home', self.config['native_home'], '--web-home', str(self.home),
                '--task-id', str(self.config.get('task_id', 7)),
                '--generation-id', generation[0], '--started-at', generation[1]],
                env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.startup_notice('启动检查暂未启动，稍后重试；每日续期任务保持原计划。')

    def stop_startup_check(self):
        if self.startup_check is not None and self.startup_check.poll() is None:
            self.startup_check.terminate()
            try:
                self.startup_check.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.startup_check.kill()
                self.startup_check.wait(timeout=5)

    def start_schedule_sync(self):
        """只同步原 DSM 任务的频率，签发仍由原任务独立执行。"""
        if self.stopping or self.startup_requested_generation is None:
            return
        current = self.clock()
        try:
            if self.schedule_sync is not None:
                result = self.schedule_sync.poll()
                if result is None:
                    elapsed = current - self.schedule_attempted_at
                    if elapsed >= SCHEDULE_SYNC_TIMEOUT or elapsed < 0:
                        if self.schedule_terminating_at is None:
                            self.schedule_sync.terminate()
                            self.schedule_terminating_at = current
                        elif not self.schedule_killed and current - self.schedule_terminating_at >= 5:
                            self.schedule_sync.kill()
                            self.schedule_killed = True
                    return
                self.schedule_sync = None
                self.schedule_terminating_at = None
                self.schedule_killed = False
                # 慢同步结束后先让等待的启动补查执行，避免再次同周期争锁。
                if self.startup_generation is not None and not self.startup_done:
                    return
            if self.startup_check is not None and self.startup_check.poll() is None:
                return
            if (self.schedule_attempted_at is not None
                    and 0 <= current - self.schedule_attempted_at < SCHEDULE_SYNC_SECONDS):
                return
            self.schedule_attempted_at = current
            script = self.code / 'adaptive_schedule.py'
            info = script.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError('计划同步程序权限无效')
            self.schedule_sync = subprocess.Popen([sys.executable, '-I', str(script),
                '--native-home', self.config['native_home'], '--web-home', str(self.home),
                '--task-id', str(self.config.get('task_id', 7))], env=self.env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.startup_notice('自适应计划暂未同步，稍后重试；原 DSM 任务继续执行。')

    def stop_schedule_sync(self):
        if self.schedule_sync is not None and self.schedule_sync.poll() is None:
            self.schedule_sync.terminate()
            try:
                self.schedule_sync.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.schedule_sync.kill()
                self.schedule_sync.wait(timeout=5)
    def publish_health(self):
        item = self.observed_container
        state = item.get('State', {}) if isinstance(item, dict) else {}
        running = state.get('Running') if type(state.get('Running')) is bool else None
        raw_health = state.get('Health', {}).get('Status') if isinstance(state.get('Health', {}), dict) else None
        health = raw_health if raw_health in ('healthy', 'unhealthy', 'starting') else 'unknown'
        if self.paused_instance:
            health = 'starting' if self.project_granted else 'unhealthy'
        restart_count = item.get('RestartCount') if isinstance(item, dict) else None
        restart_count = restart_count if type(restart_count) is int and restart_count >= 0 else None
        started_at, uptime = None, None
        try:
            began = health_monitor.timestamp(state.get('StartedAt'))
            if 0 < began <= time.time():
                started_at = health_monitor.utc(began)
                uptime = max(0, int(time.time() - began)) if running else None
        except (ValueError, TypeError, OverflowError):
            pass
        container_status = ('error' if running is False or health == 'unhealthy' else
                            'ok' if running and health == 'healthy' else 'warning' if running else 'unknown')
        components = [{'key': 'container', 'label': '管理容器', 'status': container_status,
                       'message': {'ok': '容器及 HTTPS 健康检查正常', 'error': '容器未运行或健康检查失败',
                                   'warning': '容器运行中，健康检查结果尚未确认', 'unknown': '容器状态暂未确认'}[container_status]}]
        labels = {'bridge': '群晖桥接', 'tls': '管理页 HTTPS 证书', 'access': '访问策略与防火墙'}
        for key, label in labels.items():
            status = self.health.get(key, 'unknown')
            components.append({'key': key, 'label': label, 'status': status,
                               'message': {'ok': '检查正常', 'warning': '正在等待任务或服务就绪',
                                           'error': '检查失败，管理入口已进入保护流程', 'unknown': '本轮尚未确认'}[status]})
        alive = self.monitor is not None and self.monitor.poll() is None
        components.append({'key': 'monitor', 'label': '独立证书监测', 'status': 'ok' if alive else 'warning',
                           'message': '主机监测进程运行中' if alive else '监测进程暂未运行，等待监督程序重建'})
        snapshot = {'version': 1, 'checked_at': health_monitor.utc(), 'components': components,
                    'container': {'running': running, 'health': health, 'restart_count': restart_count,
                                  'oom_killed': state.get('OOMKilled') if type(state.get('OOMKilled')) is bool else None,
                                  'started_at': started_at, 'uptime_seconds': uptime}}
        try:
            health_monitor.write_json(self.home / 'runtime-health.json', snapshot, os.geteuid())
        except (OSError, ValueError):
            pass

    def report(self, status, message):
        try:
            self.log(status, message)
            return True
        except OSError:
            # 磁盘或日志输出故障不能阻止安全停服，也不累积启动就绪时间。
            self.ready_since = None
            return False

    def start_bridge(self):
        if self.bridge is not None and self.bridge.poll() is None:
            return
        self.ready_since = None
        self.phase = 'bridge'
        if self.bridge is not None:
            self.report('stopping', '群晖桥接进程已退出，正在停止管理容器并重建桥接。')
            self.protective_stop()
        else:
            self.report('starting', '正在启动群晖桥接，管理容器须等待环境连续稳定。')
        log_path = self.home / 'bridge.log'
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as log:
            self.bridge = subprocess.Popen([sys.executable, '-I', str(Path(self.config['native_home']) / 'web/host_bridge.py'), '--home', self.config['native_home'], '--socket', str(self.home / 'bridge/certweb.sock'), '--task-id', str(self.config.get('task_id', 7)), '--uid', '10100', '--gid', '10100', '--parent-pid', str(os.getpid()), '--management-host', self.config['hostname'], '--access-policy', str(self.access_path)], env=self.env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def take_firewall_failure(self):
        diagnostic = firewall_diagnostic(getattr(self.guard, 'last_diagnostic', None))
        self.guard.last_diagnostic = None
        try:
            return {'at': health_monitor.utc(), 'diagnostic': diagnostic} if diagnostic else None
        except (OSError, ValueError, OverflowError):
            return None

    @staticmethod
    def firewall_detail(event):
        if event is None:
            return ''
        diagnostic = event['diagnostic']
        return '（IPv{}：{}）'.format(diagnostic['family'], FIREWALL_REASONS[diagnostic['reason']])

    @staticmethod
    def project_uses_readiness_gate(item):
        environment = item.get('Config', {}).get('Env') if item else None
        return (isinstance(environment, list)
                and [value for value in environment if isinstance(value, str)
                     and value.startswith('CERTWEB_PROJECT_MODE=')] == ['CERTWEB_PROJECT_MODE=1'])

    def can_repair_starting_project(self):
        try:
            # 项目可在两次轮询间启动。先撤销旧租约，再确认容器仍受就绪检查约束。
            self.project_ready(False)
            item = self.container()
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.TimeoutExpired):
            return False
        state = (item or {}).get('State', {})
        return state.get('Running') is True and not state.get('Restarting') and self.project_uses_readiness_gate(item)

    def same_running_project(self, item, instance):
        return (instance is not None and self.project_instance(item) == instance
                and item['State'].get('Running') is True and not item['State'].get('Restarting')
                and self.project_uses_readiness_gate(item))

    def record_firewall_failure(self, event):
        if event is None:
            return
        uid = os.geteuid()
        try:
            with health_monitor.locked(self.home / 'firewall-events.lock', uid):
                path = self.home / 'firewall-events.json'
                previous = health_monitor.read_json(path, {'version': 1, 'items': []}, uid, limit=64 * 1024)
                if (not isinstance(previous, dict) or set(previous) != {'version', 'items'}
                        or type(previous['version']) is not int or previous['version'] != 1 or not isinstance(previous['items'], list)
                        or len(previous['items']) > 32):
                    return
                for item in previous['items']:
                    if (not isinstance(item, dict) or set(item) not in ({'at', 'diagnostic'}, {'at', 'diagnostic', 'repair'})
                            or not isinstance(item['at'], str) or len(item['at']) > 40
                            or firewall_diagnostic(item['diagnostic']) is None
                            or ('repair' in item and item['repair'] not in ('succeeded', 'failed'))):
                        return
                    health_monitor.timestamp(item['at'])
                health_monitor.write_json(path, {'version': 1, 'items': [event] + previous['items'][:31]}, uid)
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            pass

    def wait_https_closed(self):
        """只接受本次撤销文件上的确认。旧镜像没有确认机制，超时后仍停容器。"""
        path = self.home / 'bridge/project-ready.json'
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r') as handle:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & 0o022 or json.loads(handle.read(1025))['ready'] is not False):
                return False
            for _ in range(25):
                if self.stopping:
                    return False
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    # 独立核实宿主端口可重新绑定，不调用 listen，也不依赖防火墙下的连接结果。
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            probe.bind((self.config['bind'], self.config['port']))
                            return os.path.samestat(info, path.lstat())
                    except OSError:
                        return False
                fcntl.flock(fd, fcntl.LOCK_UN)
                time.sleep(0.1)
        return False

    def pause_https(self, failure):
        instance = self.paused_instance or self.granted_instance
        if not self.project or not self.started or not instance:
            return False
        now = self.clock()
        if self.entry_unknown_since is None:
            self.entry_unknown_since = now
        elif not 0 <= now - self.entry_unknown_since < FIREWALL_PAUSE_SECONDS:
            return False
        self.project_ready(False)
        self.ready_since = None
        if not self.wait_https_closed():
            return False
        item = self.container()
        if not self.same_running_project(item, instance):
            return False
        if not self.paused_instance:
            record = self.project_record()
            if (record.get('status') != 'healthy' or record.get('instance') != instance
                    or not self.save_project_status('protected', instance, cause='entry_order_unknown')):
                return False
            self.paused_instance = instance
            self.unhealthy_since = now
            self.record_firewall_failure(failure)
        self.observed_container = item
        return self.report('blocked', '已暂停管理 HTTPS，容器保持运行，等待防火墙入口恢复'
                           + self.firewall_detail(failure) + '。')

    def apply_access_policy(self):
        self.phase = 'policy'
        self.guard.last_diagnostic = None
        policy = read_policy(self.access_path)
        identity = (policy['mode'], policy['revision'])
        if self.last_policy is not None and self.last_policy != identity:
            self.ready_since = None
            self.report('reconfiguring', '管理入口访问策略已变化，重新检查启动条件。')
        self.guard.access_mode = policy['mode']
        if not self.guard.valid():
            failure = self.take_firewall_failure()
            self.policy_fault = failure['diagnostic']['reason'] if failure else 'policy'
            if self.policy_fault == 'entry_order_unknown' and self.pause_https(failure):
                # 入口未知时既不写防火墙，也不签发就绪租约。
                return None
            repaired, repair_failure = False, None
            attempted = False
            if failure and failure['diagnostic']['reason'] not in ('entry_order_unknown', 'query_failed'):
                attempted = self.started
                if self.project and not attempted:
                    attempted = self.can_repair_starting_project()
            ready_before_repair = None if self.project and not self.project_granted else self.ready_since
            if attempted:
                self.report('repairing', '检测到管理入口防火墙规则变化' + self.firewall_detail(failure) + '，正在原子修复本服务规则。')
                try:
                    repaired = self.guard.repair_live() is True
                except (OSError, ValueError, TypeError, KeyError, RuntimeError, GuardError, subprocess.TimeoutExpired):
                    pass
                repair_failure = self.take_firewall_failure()
                failure['repair'] = 'succeeded' if repaired else 'failed'
            if repaired:
                self.record_firewall_failure(failure)
                self.report('repaired', '管理入口防火墙规则已原子修复并验证，管理容器保持运行。')
                self.ready_since = ready_before_repair
            else:
                self.ready_since = None
                reason = '防火墙原子修复未确认' if attempted else '检测到管理入口防火墙规则变化'
                self.report('stopping', reason + self.firewall_detail(repair_failure or failure) + '，正在停止管理容器后修复规则。')
                try:
                    self.protective_stop()
                finally:
                    # 保留修复前证据；归档失败不能妨碍关闭不安全的入口。
                    self.record_firewall_failure(failure)
                    self.record_firewall_failure(repair_failure)
                self.guard.install()
        write_applied(self.access_path, policy)
        # 入口已确认。只重置连续异常计时，保留暂停实例和整段中断的告警计时。
        self.entry_unknown_since = None
        self.policy_fault = None
        self.last_policy = identity
        return policy

    def bridge_ready(self):
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(3)
                connection.connect(str(self.home / 'bridge/certweb.sock'))
            return self.bridge.poll() is None
        except OSError:
            return False

    def reconcile(self):
        """单次检查；仅停止状态的容器需要完整稳定窗口。"""
        if self.stopping:
            return
        self.health = {}
        self.observed_container = None
        self.policy_fault = None
        try:
            policy = self.apply_access_policy()
            if policy is None:
                self.health['access'] = 'error'
                return
            self.health['access'] = 'ok'
            self.phase = 'tls'
            tls_ready = True
            try:
                changed = sync_tls(Path(self.config['native_home']), self.home / 'tls', self.config['hostname'])
                if changed:
                    self.ready_since = None
            except TLSBusy:
                self.ready_since = None
                tls_ready = False
                if not (self.home / 'tls/current.cert').exists():
                    raise RuntimeError('HTTPS 材料尚未就绪')
            self.health['tls'] = 'ok' if tls_ready else 'warning'
            self.phase = 'bridge'
            self.start_bridge()
            bridge_ready = self.bridge_ready()
            self.health['bridge'] = 'ok' if bridge_ready else 'warning'
            credentials_ready = (self.home / 'data/auth.sqlite3').exists()
            self.phase = 'docker'
            item = self.container()
            self.observed_container = item
            running = bool(item and item.get('State', {}).get('Running') and not item['State'].get('Restarting'))
            if self.paused_instance and (not running or self.project_instance(item) != self.paused_instance):
                self.clear_pause()
                self.project_ready(False)
                self.ready_since = None
            recovery = self.observe_project(item, running) if self.project else None
            if running:
                self.started = True
                if not self.project or self.project_granted:
                    self.ready_since = None
            elif self.started:
                self.started = False
                self.project_ready(False)
                self.ready_since = None
                self.report('waiting', '检测到项目容器已停止；宿主监督继续运行，等待从 Container Manager 项目启动。' if self.project else
                            '检测到管理容器因内存不足退出，等待环境连续稳定后重新启动。'
                            if item and item.get('State', {}).get('OOMKilled') is True
                            else '检测到管理容器已退出，等待环境连续稳定后重新启动。')
            if (not tls_ready and self.project and self.project_granted and running and self.granted_instance
                    and self.granted_instance == self.project_instance(item) and self.project_uses_readiness_gate(item)):
                self.phase = 'tls'
                validate_cached_tls(self.home / 'tls', self.config['hostname'])
                tls_ready = True
            if not tls_ready:
                self.project_ready(False)
                self.phase = 'tls'
                self.ready_since = None
                self.report('waiting', '续期任务正在处理 HTTPS 材料，暂停管理容器启动计时。')
                return
            if not bridge_ready:
                self.project_ready(False)
                self.phase = 'bridge'
                self.ready_since = None
                self.report('waiting', '等待群晖桥接服务就绪，暂停管理容器启动计时。')
                return
            if not credentials_ready:
                self.project_ready(False)
                self.phase = 'credentials'
                self.ready_since = None
                self.report('setup', '等待管理员账号初始化。')
                return
            if self.project:
                has_gate = self.project_uses_readiness_gate(item)
                if running and not has_gate:
                    self.phase = 'project-config'
                    raise RuntimeError('请在 Container Manager 项目中应用新配置')
                if not self.project_granted:
                    current = self.clock()
                    if self.ready_since is None or current < self.ready_since:
                        self.ready_since = current
                    if current - self.ready_since < START_STABLE_SECONDS:
                        self.project_ready(False)
                        self.report('stabilizing', '项目启动条件已就绪，等待连续稳定 60 秒后开放管理服务。')
                        return
                    if self.paused_instance:
                        self.phase = 'policy'
                        if read_policy(self.access_path) != policy or not self.guard.valid():
                            raise RuntimeError('重新开放前访问策略校验失败')
                        self.phase = 'docker'
                        current_item = self.container()
                        if not self.same_running_project(current_item, self.paused_instance):
                            self.project_ready(False)
                            self.ready_since = None
                            return
                        self.observed_container = current_item
                    if not self.report('starting', '环境已连续稳定 60 秒，正在开放项目 HTTPS 服务。'):
                        self.project_ready(False)
                        return
                if self.stopping:
                    self.project_ready(False)
                    return
                if recovery:
                    if not has_gate or not self.recover_project(recovery):
                        self.project_ready(False)
                        self.ready_since = None
                        return
                    running = True
                if self.stopping:
                    self.project_ready(False)
                    return
                if running:
                    self.finish_project_boot()
                if self.paused_instance and not self.project_granted:
                    self.resume_after = time.time()
                self.project_ready(True)
                self.project_granted = True
                self.granted_instance = self.project_instance(self.observed_container) if running else None
                self.phase = 'running' if running else 'project'
                if self.paused_instance:
                    self.report('starting', '管理 HTTPS 已重新授权，等待新的健康检查。')
                    return
                self.report('running' if running else 'waiting', '管理服务由 Container Manager 项目托管。' if running
                            else '宿主条件已就绪，等待在 Container Manager 项目中启动容器。')
                return
            if not running:
                self.phase = 'stability'
                current = self.clock()
                if self.ready_since is None or current < self.ready_since:
                    self.ready_since = current
                if current - self.ready_since < START_STABLE_SECONDS:
                    self.report('stabilizing', '启动条件已就绪，等待连续稳定 60 秒后启动管理容器。')
                    return
                # 启动前消耗本次稳定窗口；失败或立即退出均须重新等待。
                self.ready_since = None
                self.phase = 'start'
                if not self.report('starting', '环境已连续稳定 60 秒，正在启动管理容器。'):
                    return
                if self.stopping:
                    return
                self.compose('up', '-d', '--no-build')
                item = self.container()
                self.observed_container = item
                if not item or not item.get('State', {}).get('Running') or item['State'].get('Restarting'):
                    raise RuntimeError('管理容器启动后未保持运行')
                self.started = True
            self.phase = 'running'
            self.report('running', '管理服务运行中，访问模式：{}。'.format('仅内网' if policy['mode'] == 'lan' else '允许外网'))
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, GuardError, subprocess.TimeoutExpired):
            self.ready_since = None
            firewall_failure = self.take_firewall_failure() if self.phase == 'policy' else None
            if firewall_failure:
                self.policy_fault = firewall_failure['diagnostic']['reason']
            key = {'policy': 'access', 'tls': 'tls', 'bridge': 'bridge'}.get(self.phase)
            if key:
                self.health[key] = 'error'
            self.observed_container = None
            labels = {'policy': '访问策略或防火墙检查失败', 'tls': 'HTTPS 材料检查失败',
                      'bridge': '群晖桥接检查失败', 'docker': 'Docker 状态检查失败',
                      'project-config': 'Container Manager 项目尚未应用启动检查配置，请在项目中重新构建',
                      'start': '管理容器启动失败'}
            reason = labels.get(self.phase, '管理服务启动条件检查失败') + self.firewall_detail(firewall_failure)
            self.report('stopping', reason + '，正在停止管理容器。')
            stopped = True
            try:
                self.protective_stop()
            except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.TimeoutExpired):
                stopped = False
            finally:
                self.record_firewall_failure(firewall_failure)
            self.report('blocked', reason + '，管理服务保持关闭，等待环境恢复稳定。' if stopped
                     else reason + '，且无法确认管理容器已关闭；请通过 NAS 检查。')
        finally:
            self.start_target = None
            if self.project:
                self.check_project_health()
            self.publish_health()

    def serve(self):
        fd = os.open(str(self.home / 'supervisor.lock'), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0
            private_json(self.home / 'supervisor.pid', {'pid': os.getpid()})
            self.project_ready(False)
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, lambda *_: setattr(self, 'stopping', True))
            try:
                self.prepare_project_boot()
                self.startup_requested_generation = (secrets.token_hex(32), dt.datetime.now(dt.timezone.utc).isoformat())
                self.start_schedule_sync()
                self.start_startup_check()
                while not self.stopping:
                    self.reconcile()
                    self.start_monitor()
                    self.start_schedule_sync()
                    self.start_startup_check()
                    for _ in range(self.poll_interval()):
                        if self.stopping:
                            break
                        time.sleep(1)
            finally:
                self.phase = 'shutdown'
                self.report('stopping', '监督进程正在退出，停止管理容器与群晖桥接。')
                stopped = True
                try:
                    self.stop_container()
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    stopped = False
                try:
                    self.stop_schedule_sync()
                except (OSError, subprocess.TimeoutExpired):
                    pass
                try:
                    self.stop_startup_check()
                except (OSError, subprocess.TimeoutExpired):
                    pass
                try:
                    self.stop_monitor()
                except (OSError, subprocess.TimeoutExpired):
                    pass
                if self.bridge is not None and self.bridge.poll() is None:
                    self.bridge.terminate()
                    try:
                        self.bridge.wait(timeout=300)
                    except subprocess.TimeoutExpired:
                        self.bridge.kill()
                        self.bridge.wait(timeout=5)
                self.report('stopped' if stopped else 'blocked', '管理服务已停止，原证书续期任务不受影响。' if stopped else '监督进程已退出，但无法确认管理容器已关闭；请通过 NAS 检查。')
                (self.home / 'supervisor.pid').unlink(missing_ok=True)
        return 0 if stopped else 1


def process_matches(pid, script, config_path):
    try:
        if type(pid) is not int or pid <= 1:
            return False
        args = Path('/proc/{}/cmdline'.format(pid)).read_bytes().split(b'\0')
        return str(script).encode() in args and str(config_path).encode() in args and b'serve' in args
    except OSError:
        return False


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
    parser.add_argument('command', choices=['start', 'serve', 'stop', 'status', 'set-access-mode'])
    parser.add_argument('--mode', choices=['lan', 'public'])
    args = parser.parse_args(argv)
    if args.command == 'set-access-mode' and args.mode is None:
        parser.error('set-access-mode 需要 --mode lan 或 --mode public')
    if os.geteuid() != 0:
        parser.error('必须在群晖 root 终端运行')
    os.umask(0o077)
    try:
        config = load_config(args.config)
        home = Path(config['home'])
        if args.command == 'set-access-mode':
            policy_path = home / 'access/access.json'
            current = initialize_policy(policy_path)
            updated = write_policy(policy_path, args.mode, current['revision'])
            print(json.dumps({'access_mode': updated['mode'], 'message': '访问模式已保存，运行中的管理服务会自动应用。'}, ensure_ascii=False))
            return 0
        script = Path(__file__).resolve()
        pid_path = home / 'supervisor.pid'
        pid = json.loads(pid_path.read_text()).get('pid') if pid_path.exists() else None
        alive = process_matches(pid, script, args.config)
        if args.command == 'status':
            print(json.dumps({'supervisor_running': alive, 'state': json.loads((home / 'deployment-state.json').read_text()) if (home / 'deployment-state.json').exists() else None}, ensure_ascii=False))
            return 0
        if args.command == 'start':
            if alive:
                return 0
            log = home / 'supervisor.log'
            if log.exists() and log.stat().st_size > 2 * 1024 * 1024:
                os.replace(str(log), str(log) + '.1')
            fd = os.open(str(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'a') as handle:
                subprocess.Popen([sys.executable, '-I', str(script), '--config', str(args.config), 'serve'], stdin=subprocess.DEVNULL, stdout=handle, stderr=handle, start_new_session=True)
            return 0
        if args.command == 'stop':
            if alive:
                os.kill(pid, signal.SIGTERM)
                for _ in range(350):
                    if not process_matches(pid, script, args.config):
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError('管理服务尚未完成退出')
            service = Deployment(config, args.config)
            service.phase = 'shutdown'
            service.stop_container()
            service.log('stopped', '管理服务已停止，原证书续期任务不受影响。')
            return 0
        return Deployment(config, args.config).serve()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        print('管理服务操作失败，请检查私有部署配置或运行状态。', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
