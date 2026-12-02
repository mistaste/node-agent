#!/usr/bin/env python3
"""Repair an inherited resolver without restarting the live Naive listener.

Run preflight first; --apply requires its exact container ID. Backups remain
root-only. Compose carries the same DNS setting across future recreation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

CONTAINER = 'guardex-node-transport-bundle-runner-1'
DNS = ['1.1.1.1', '1.0.0.1']
RESOLVER = '# Guardex routed IPv4 DNS; managed by ops/transport-dns/repair.py\n' + ''.join(
    'nameserver ' + address + '\n' for address in DNS)


def compose_dns(text):
    match = re.search(r'^  transport-bundle-runner:\n(?P<body>(?:(?!^  [\w-]+:).|\n)*)', text, re.M)
    if not match:
        raise ValueError('missing transport runner service')
    body = match['body']
    if re.search(r'^    dns:', body, re.M):
        return text
    return text[:match.start('body')] + '    dns:\n      - 1.1.1.1\n      - 1.0.0.1\n' + text[match.start('body'):]


def resolver_path(value):
    identifier = value['Id']
    if not re.fullmatch('[0-9a-f]{64}', identifier):
        raise ValueError('invalid container ID')
    expected = '/var/lib/docker/containers/' + identifier + '/resolv.conf'
    if value['Name'] != '/' + CONTAINER or value['ResolvConfPath'] != expected:
        raise ValueError('unexpected container or resolver path')
    if not value['State']['Running'] or value['HostConfig']['NetworkMode'] != 'host':
        raise ValueError('runner must be running in host network mode')
    return Path(expected)


def call(args):
    return subprocess.check_output(args, text=True, timeout=30)


def stable_inspect(value):
    # Docker returns bind mounts in varying order across inspect calls.
    value = json.loads(json.dumps(value))
    value['Mounts'] = sorted(value.get('Mounts', []), key=lambda mount: mount['Destination'])
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--expected-id')
    parser.add_argument('--backup', default='/root/guardex-transport-dns-20261202')
    args = parser.parse_args()
    assert os.geteuid() == 0
    os.umask(0o077)
    inspect = lambda: stable_inspect(json.loads(call(['docker', 'inspect', CONTAINER]))[0])
    before = inspect()
    resolver = resolver_path(before)
    assert not resolver.is_symlink()
    old_resolver = resolver.read_bytes()
    labels = before['Config']['Labels']
    files = labels['com.docker.compose.project.config_files'].split(',')
    base = Path(files[0])
    assert str(base) == '/opt/guardex-node/docker-compose.yml' and not base.is_symlink()
    old_compose = base.read_bytes()
    new_compose = compose_dns(old_compose.decode()).encode()
    command = ['docker', 'compose', '--project-name', labels['com.docker.compose.project']]
    for file in files:
        command += ['-f', file]
    model = lambda: json.loads(call(command + ['config', '--format', 'json']))
    old_model = model()
    for address in DNS:
        answer = call(['docker', 'exec', '-u', '65532', CONTAINER,
                       'nslookup', 'config2.cedarport.uk', address])
        assert '82.208.22.95' in answer, 'routed IPv4 DNS failed'
    summary = {'id': before['Id'], 'image': before['Image'], 'pid': before['State']['Pid'],
               'configured_dns': before['HostConfig']['Dns'],
               'resolver_sha256': hashlib.sha256(old_resolver).hexdigest(),
               'compose_needs_update': new_compose != old_compose}
    if not args.apply:
        print(json.dumps(summary))
        return
    assert args.expected_id == before['Id'], 'container changed since preflight'
    backup = Path(args.backup)
    backup.mkdir(mode=0o700, exist_ok=False)
    (backup / 'resolv.conf.before').write_bytes(old_resolver)
    (backup / 'compose.before').write_bytes(old_compose)
    (backup / 'inspect.private.json').write_text(json.dumps(before))
    try:
        assert inspect() == before, 'container changed before apply'
        if new_compose != old_compose:
            base.write_bytes(new_compose)
        new_model = model()
        expected_model = json.loads(json.dumps(old_model))
        expected_model['services']['transport-bundle-runner']['dns'] = DNS
        assert new_model == expected_model, 'unexpected Compose difference'
        # Keep the inode: /etc/resolv.conf is a live Docker bind mount. Docker
        # preserves a manually changed resolver; Compose supplies it on recreate.
        assert resolver.read_bytes() == old_resolver
        with resolver.open('r+b') as stream:
            stream.write(RESOLVER.encode())
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
        assert call(['docker', 'exec', CONTAINER, 'cat', '/etc/resolv.conf']) == RESOLVER
        current = inspect()
        assert current == before, 'container configuration/process changed'
        summary.update(applied=True, no_restart=True, compose_persistent=True)
        (backup / 'receipt.json').write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary))
    except BaseException:
        base.write_bytes(old_compose)
        with resolver.open('r+b') as stream:
            stream.write(old_resolver)
            stream.truncate()
        raise


if __name__ == '__main__':
    main()
