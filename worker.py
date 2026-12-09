#!/usr/bin/env python3
"""Isolated source build per upload; never reuse a generated engine."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data'


def status(job, state, stage, **extra):
    tmp = job / 'status.tmp'
    tmp.write_text(json.dumps(dict(state=state, stage=stage, **extra), ensure_ascii=False))
    tmp.replace(job / 'status.json')
    print(stage, flush=True)


def run(args, env, cwd):
    print('+ ' + ' '.join(map(str, args)), flush=True)
    process = subprocess.Popen(list(map(str, args)), cwd=cwd, env=env, start_new_session=True)
    try:
        code = process.wait(timeout=600)
    except BaseException:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    if code:
        raise RuntimeError(f'{Path(args[0]).name} failed (exit {code}); see compilation log')


def signing(env):
    private = ROOT / 'private'
    private.mkdir(mode=0o700, exist_ok=True)
    with (private / 'sign.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        password_file = private / 'password'
        if not password_file.exists():
            password_file.write_text(secrets.token_urlsafe(32))
            password_file.chmod(0o600)
        env['ASSETWEB_SIGN_PASS'] = password_file.read_text().strip()
        key = Path(os.environ.get('ASSETWEB_KEYSTORE', str(private / 'sign.p12'))).resolve()
        alias = os.environ.get('ASSETWEB_KEY_ALIAS', 'assetweb')
        if os.environ.get('ASSETWEB_KEYSTORE'):
            env['ASSETWEB_SIGN_PASS'] = os.environ['ASSETWEB_KEY_PASSWORD']
            if not key.is_file():
                raise RuntimeError('Configured signing keystore is missing')
        elif not key.exists():
            pending = private / 'sign.pending.p12'
            pending.unlink(missing_ok=True)
            run(['keytool', '-genkeypair', '-keystore', pending, '-storetype', 'PKCS12',
                 '-alias', alias, '-keyalg', 'RSA', '-keysize', '3072', '-validity', '3650',
                 '-dname', 'CN=AssetWeb local signing', '-storepass:env', 'ASSETWEB_SIGN_PASS'], env, ROOT)
            pending.chmod(0o600)
            pending.replace(key)
        return key, alias


def main():
    if len(sys.argv) != 2 or not re.fullmatch('[a-f0-9]{32}', sys.argv[1]):
        raise SystemExit('Expected job capability ID')
    job = DATA / sys.argv[1]
    env = os.environ.copy()
    build = job / 'build'
    stage = '准备独立源码目录'
    try:
        status(job, 'running', stage)
        source = Path(env.get('ASSETWEB_TOOL', str(ROOT / 'tool'))).resolve()
        if not source.is_dir():
            raise RuntimeError(f'Missing tool source: {source}')
        build.mkdir()
        for name in ['AssetCrypt.java', 'BinaryManifest.java', 'RuntimeDex.java', 'ElfAlignment.java', 'build-jar.sh', 'THIRD-PARTY-NOTICES.txt']:
            shutil.copy2(source / name, build / name)
        for name in ['engine', 'licenses', 'pine16k']:
            shutil.copytree(source / name, build / name, ignore=shutil.ignore_patterns('out', '__pycache__'))
        deps = ROOT / 'deps'
        env.setdefault('ANDROID_API', str(deps / 'compile-api'))
        env.setdefault('DX_JAR', str(deps / 'dx.jar'))
        env.setdefault('STRIPPER', str(deps / 'MigrateAssets.java'))
        for key, filename in [('DEXLIB2_JAR', 'dexlib2.jar'), ('GUAVA_JAR', 'guava.jar'), ('APKSIG_JAR', 'apksig.jar'), ('JSR305_JAR', 'jsr305.jar')]:
            env.setdefault(key, str(deps / filename))
        env['DEXLIB_CP'] = env['DEXLIB2_JAR'] + ':' + env['GUAVA_JAR']
        stage = '从固定源码重新编译 Pine ARM64 / ARMv7 SO'
        status(job, 'running', stage)
        run(['bash', build / 'pine16k/build-pine.sh'], env, build)
        env['PINE_AAR'] = str(build / 'pine16k/out/core-0.3.0-pine16k.aar')
        stage = '重新编译资源解密 ARM64 / ARMv7 SO 与入口 DEX'
        status(job, 'running', stage)
        run(['bash', build / 'engine/build-engine.sh'], env, build)
        stage = '组装本任务专用 JAR'
        status(job, 'running', stage)
        run(['bash', build / 'build-jar.sh'], env, build)
        evidence = {'job': job.name, 'built_at': time.time(), 'cache_reused': False, 'libraries': {}}
        for p in sorted((build / 'resources').glob('*.so')):
            evidence['libraries'][p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
        (job / 'build-evidence.json').write_text(json.dumps(evidence, indent=2))
        stage = '加密资源、注入入口并签名 APK'
        status(job, 'running', stage)
        key, alias = signing(env)
        run(['java', '-Xmx1024m', '-jar', build / 'assetcrypt.jar', 'encrypt', job / 'input.apk', job / 'output.apk',
             '--ks', key, '--alias', alias, '--storepass-env', 'ASSETWEB_SIGN_PASS'], env, build)
        status(job, 'done', '完成；请在目标设备验证启动和播放', build=evidence)
    except Exception as error:
        (job / 'output.apk').unlink(missing_ok=True)
        status(job, 'failed', stage, error=str(error))
        print(f'{type(error).__name__}: {error}', flush=True)
        return 1
    finally:
        if build.exists():
            shutil.rmtree(build)
    return 0


if __name__ == '__main__':
    sys.exit(main())
