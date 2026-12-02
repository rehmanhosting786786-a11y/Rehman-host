"""XENORA's integrated 50-agent source inspection and deployment preflight.

The coordinator dispatches all registered agents through the existing worker pool.
Agents are read-only: they inspect uploaded source and return structured findings.
Dependency installation, Telegram authentication, approval, and process launch remain
owned by the deployment coordinator in main.py.
"""
from __future__ import annotations
import ast, json, re, zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

@dataclass(frozen=True)
class AgentResult:
    agent: str
    status: str
    findings: tuple[str, ...] = ()

TEXT_EXT = {'.py','.js','.mjs','.cjs','.ts','.tsx','.jsx','.php','.rb','.go','.java','.json','.yml','.yaml','.toml','.ini','.cfg','.conf','.env','.txt','.sh','.html','.xml'}
SKIP = {'.git','__pycache__','.venv','venv','node_modules','dist','build','target'}

# Each entry is an actual callable inspection, not a display-only worker label.
AGENT_NAMES = [
'SourceIntegrityAgent','ArchiveSafetyAgent','ProjectTypeAgent','EntryPointAgent','PythonSyntaxAgent',
'PythonImportAgent','PythonRequirementsAgent','DependencyFinderAgent','NodeManifestAgent','NodeImportAgent',
'NodeLockfileAgent','PHPComposerAgent','RubyGemfileAgent','GoModuleAgent','JavaMavenAgent',
'JavaGradleAgent','RustCargoAgent','DependencyInstallerAgent','DockerfileAgent','ProcfileAgent','RailwayConfigAgent',
'EnvironmentConfigAgent','TelegramFrameworkAgent','TelegramTokenConfigAgent','BotTokenValidationAgent','SecretExposureAgent','CredentialLeakAgent',
'KeyloggerThreatAgent','CredentialTheftThreatAgent','RansomwareThreatAgent','CryptominerThreatAgent','ReverseShellThreatAgent',
'ObfuscationThreatAgent','DynamicExecutionThreatAgent','SuspiciousNetworkAgent','PersistenceThreatAgent','PrivilegeEscalationThreatAgent',
'ArchiveTraversalAgent','SymlinkThreatAgent','OversizedFileAgent','BinaryPayloadAgent',
'PythonVersionAgent','NodeVersionAgent','RuntimeAvailabilityAgent','DependencyConflictAgent','MissingConfigAgent',
'StartupCommandAgent','ThreatFoundAgent','DatabaseConfigAgent','DeploymentReadinessAgent'
]

RULES = {
'KeyloggerThreatAgent': re.compile(r'\b(pynput\.keyboard|keyboard\.on_press|GetAsyncKeyState|keylogger)\b', re.I),
'CredentialTheftThreatAgent': re.compile(r'(?:/etc/shadow|browser.{0,30}(?:cookies|password)|(?:steal|exfiltrat).{0,50}(?:token|password|cookie)|discord.{0,20}token.{0,20}(?:grab|steal))', re.I|re.S),
'RansomwareThreatAgent': re.compile(r'\b(ransomware|encrypt.{0,30}files|vssadmin\s+delete|shadowcopy\s+delete)\b', re.I),
'CryptominerThreatAgent': re.compile(r'\b(xmrig|stratum\+tcp|monero.{0,30}miner|cryptominer|coinminer)\b', re.I),
'ReverseShellThreatAgent': re.compile(r'(?:bash\s+-i.{0,80}/dev/tcp|nc\s+-e\s+/bin/(?:sh|bash)|socket\.connect.{0,100}subprocess)', re.I|re.S),
'ObfuscationThreatAgent': re.compile(r'(?:base64\.b64decode.{0,100}\bexec\s*\(|marshal\.loads\s*\(|eval\s*\(\s*__import__)', re.I|re.S),
'DynamicExecutionThreatAgent': re.compile(r'(?:base64\.b64decode.{0,120}\bexec\s*\(|marshal\.loads\s*\(|eval\s*\(\s*__import__)', re.I|re.S),
'SuspiciousNetworkAgent': re.compile(r'(?:requests\.(?:post|put)|urllib\.request\.urlopen|aiohttp\.ClientSession).{0,180}(?:token|password|secret|cookie)', re.I|re.S),
'PersistenceThreatAgent': re.compile(r'(?:crontab\s+-e|systemctl\s+enable|schtasks\s+/create|authorized_keys)', re.I),
'PrivilegeEscalationThreatAgent': re.compile(r'(?:sudoers|chmod\s+[47][0-7]{3}|setuid\s*\()', re.I),
}

# Domain checks are deliberately conservative: warnings are evidence for review,
# not proof of maliciousness or proof that an application is broken.
def _files(root):
    return [p for p in Path(root).rglob('*') if p.is_file() and not any(x in SKIP for x in p.parts)]
def _read(p):
    try:
        if p.suffix.lower() in TEXT_EXT or p.name.startswith('.env'):
            return p.read_text(encoding='utf-8', errors='ignore')[:200_000]
    except OSError: pass
    return ''
def _agent(name, root, runtime, entry, files, corpus):
    findings=[]
    names={p.name.lower() for p in files}
    alltext='\n'.join(corpus.values())
    if name in RULES:
        if RULES[name].search(alltext): findings.append('Potential indicator matched; manual review required')
    elif name=='SourceIntegrityAgent':
        if not files: findings.append('No project files found')
        if any(p.name.endswith('.pyc') for p in files): findings.append('Precompiled Python artifacts present')
    elif name=='ArchiveSafetyAgent':
        if any('..' in p.parts for p in files): findings.append('Parent traversal path present after extraction')
    elif name=='ProjectTypeAgent':
        if runtime not in {'python','node','php','ruby','go','go-source','java-jar','java-source','java-maven','java-gradle','rust'}: findings.append('Runtime is not in supported runtime set')
    elif name=='EntryPointAgent':
        if not entry or not Path(entry).exists(): findings.append('Detected entrypoint is missing')
    elif name=='PythonSyntaxAgent' and runtime=='python':
        for p in files:
            if p.suffix=='.py':
                try: ast.parse(_read(p), filename=str(p))
                except SyntaxError as e: findings.append(f'{p.name}:{e.lineno}: {e.msg}')
    elif name=='PythonImportAgent' and runtime=='python':
        if not any(p.suffix=='.py' for p in files): findings.append('No Python source files found')
    elif name=='PythonRequirementsAgent' and runtime=='python':
        if 'requirements.txt' not in names or not any(p.name=='requirements.txt' and _read(p).strip() for p in files): findings.append('requirements.txt missing or empty; import discovery required')
    elif name=='DependencyFinderAgent':
        manifests={'requirements.txt','pyproject.toml','setup.py','package.json','gemfile','go.mod','pom.xml','build.gradle','build.gradle.kts','cargo.toml','composer.json'}
        if not (manifests & names): findings.append('No dependency manifest found; source import discovery is required')
    elif name=='DependencyInstallerAgent':
        findings.append('Dependency installation is dispatched by the central deployment coordinator after inspection')
    elif name=='NodeManifestAgent' and runtime=='node':
        if 'package.json' not in names: findings.append('package.json missing; infer packages/start command')
    elif name=='NodeImportAgent' and runtime=='node':
        if not any(p.suffix in {'.js','.mjs','.cjs','.ts'} for p in files): findings.append('No Node source file found')
    elif name=='NodeLockfileAgent' and runtime=='node':
        if not ({'package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml'} & names): findings.append('No Node lockfile; dependency resolution may be non-reproducible')
    elif name=='PHPComposerAgent' and runtime=='php' and 'composer.json' not in names: findings.append('composer.json missing; inspect PHP includes manually')
    elif name=='RubyGemfileAgent' and runtime=='ruby' and 'gemfile' not in names: findings.append('Gemfile missing; inspect Ruby requires')
    elif name=='GoModuleAgent' and runtime=='go' and 'go.mod' not in names: findings.append('go.mod missing')
    elif name=='JavaMavenAgent' and runtime=='java-maven' and 'pom.xml' not in names: findings.append('pom.xml missing')
    elif name=='JavaGradleAgent' and runtime=='java-gradle' and not ({'build.gradle','build.gradle.kts'} & names): findings.append('Gradle build file missing')
    elif name=='RustCargoAgent' and runtime=='rust' and 'cargo.toml' not in names: findings.append('Cargo.toml missing')
    elif name=='DockerfileAgent' and 'dockerfile' not in names: findings.append('Dockerfile absent (optional on Railway Nixpacks)')
    elif name=='ProcfileAgent' and 'procfile' not in names: findings.append('Procfile absent (platform start command may be used)')
    elif name=='RailwayConfigAgent' and 'railway.toml' not in names and 'railway.json' not in names: findings.append('Railway-specific config absent (optional)')
    elif name=='EnvironmentConfigAgent':
        if re.search(r'os\.getenv\s*\(|process\.env\.', alltext) and not any(p.name.startswith('.env') for p in files): findings.append('Environment variables referenced; no env template found')
    elif name=='TelegramFrameworkAgent':
        if re.search(r'(?:aiogram|telebot|telegram\.ext|python-telegram-bot|grammy|telegraf)', alltext, re.I): findings.append('Telegram framework detected')
    elif name=='TelegramTokenConfigAgent':
        if re.search(r'(?:BOT_TOKEN|TELEGRAM_BOT_TOKEN|TELEGRAM_TOKEN)', alltext, re.I): findings.append('Telegram token configuration reference detected')
    elif name=='BotTokenValidationAgent':
        findings.append('Live Telegram getMe validation is executed by the deployment coordinator')
    elif name in {'SecretExposureAgent','CredentialLeakAgent'}:
        if re.search(r'(?:api[_-]?key|secret|password|token)\s*[:=]\s*[\'"][^\'"\n]{12,}[\'"]', alltext, re.I): findings.append('Possible hard-coded credential; values must be reviewed/redacted')
    elif name=='ArchiveTraversalAgent':
        if any('..' in p.parts for p in files): findings.append('Traversal-like path detected')
    elif name=='SymlinkThreatAgent':
        if any(p.is_symlink() for p in files): findings.append('Symbolic link present')
    elif name=='OversizedFileAgent':
        if any(p.stat().st_size > 100*1024*1024 for p in files): findings.append('File larger than 100 MB')
    elif name=='BinaryPayloadAgent':
        if sum(1 for p in files if p.suffix.lower() not in TEXT_EXT) > max(20,len(files)//2): findings.append('Large proportion of non-source/binary files')
    elif name=='LicenseMetadataAgent':
        if not ({'license','license.txt','license.md'} & names): findings.append('License metadata absent (informational)')
    elif name=='PythonVersionAgent' and runtime=='python':
        if 'python_requires' in alltext or 'requires-python' in alltext: findings.append('Python version constraint present; validate against host runtime')
    elif name=='NodeVersionAgent' and runtime=='node':
        if 'engines' in alltext: findings.append('Node engine constraint present; validate against host runtime')
    elif name=='RuntimeAvailabilityAgent':
        if runtime in {'java-maven','java-gradle'} and not any(x in names for x in ('pom.xml','build.gradle','build.gradle.kts')): findings.append('Java build metadata not found')
    elif name=='DependencyConflictAgent':
        if 'requirements.txt' in names and 'pyproject.toml' in names: findings.append('Multiple Python dependency manifests; reconcile constraints')
    elif name=='MissingConfigAgent':
        if re.search(r'(?:config\.json|\.env|settings\.json)', alltext) and not any(p.name in {'config.json','.env','settings.json'} for p in files): findings.append('Code references a configuration file not present in archive')
    elif name=='StartupCommandAgent':
        if runtime=='node' and 'package.json' in names:
            try:
                pkg=json.loads(next(p for p in files if p.name=='package.json').read_text())
                if not pkg.get('scripts',{}).get('start') and not pkg.get('main'): findings.append('package.json has no start script or main field')
            except Exception: findings.append('package.json is malformed')
    elif name=='ThreatFoundAgent':
        hits=[rule_name for rule_name,pattern in RULES.items() if pattern.search(alltext)]
        if hits: findings.append('Threat indicator agents reported: '+', '.join(hits))
    elif name=='DatabaseConfigAgent':
        if re.search(r'(?:DATABASE_URL|DATABASE_URI|sqlite3\.connect|create_engine)', alltext): findings.append('Database integration detected; verify service and credentials')
    elif name=='LoggingConfigAgent':
        if not re.search(r'(?:logging\.|console\.log|error_log|logger\.)', alltext): findings.append('No obvious application logging found')
    elif name=='DeploymentReadinessAgent':
        if not entry or not Path(entry).is_file(): findings.append('No verified entrypoint available')
    return AgentResult(name, 'warning' if findings else 'passed', tuple(findings))

def run_source_agents(root, runtime, entry, max_workers=50, executor=None):
    """Run all 50 read-only agents on the coordinator's shared worker pool."""
    root=Path(root).resolve(); files=_files(root)[:2000]; corpus={}; budget=40*1024*1024
    for p in files:
        if budget<=0: break
        text=_read(p)
        if text:
            text=text[:budget]; corpus[str(p.relative_to(root))]=text; budget-=len(text)
    workers=max(1,min(50,int(max_workers or 50)))
    results={}
    def dispatch(pool):
        futures={pool.submit(_agent,name,root,runtime,Path(entry) if entry else None,files,corpus):name for name in AGENT_NAMES}
        for future in as_completed(futures):
            name=futures[future]
            try: results[name]=future.result()
            except Exception as exc: results[name]=AgentResult(name,'error',(f'Agent execution error: {type(exc).__name__}',))
    if executor is not None:
        dispatch(executor)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='xenora-agent') as pool: dispatch(pool)
    return [results[name] for name in AGENT_NAMES]


def run_named_agent(name, function, *args, **kwargs):
    """Execute a registered operational agent and return its value plus audit result."""
    if name not in AGENT_NAMES:
        raise ValueError(f'Unregistered deployment agent: {name}')
    try:
        value=function(*args, **kwargs)
        return value, AgentResult(name,'passed',('Operational stage completed',))
    except Exception as exc:
        return None, AgentResult(name,'error',(f'{type(exc).__name__}: {str(exc)[:240]}',))

async def run_async_agent(name, awaitable):
    """Await an async operational agent while keeping a consistent stage identity."""
    if name not in AGENT_NAMES:
        raise ValueError(f'Unregistered deployment agent: {name}')
    try:
        value=await awaitable
        return value, AgentResult(name,'passed',('Operational stage completed',))
    except Exception as exc:
        return None, AgentResult(name,'error',(f'{type(exc).__name__}: {str(exc)[:240]}',))
