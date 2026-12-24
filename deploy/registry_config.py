"""Project registry.json into the files of a registry image, and build the Registry's programs."""

import argparse
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30

def read(config):
    deploy = json.loads((config / 'registry.json').read_text())
    if not isinstance(deploy, dict):
        raise ValueError('registry.json must be a RegistryDeploy object')
    return deploy


def hostname(url):
    host = urlsplit(url).netloc
    if url != f'https://{host}' or not re.fullmatch(r'[a-z0-9][a-z0-9.-]*', host):
        raise ValueError(f'expected a canonical HTTPS origin, got {url!r}')
    return host


def ports(deploy):
    ports = [deploy[field] for field in ('writer_port', 'mcp_port', 'json_port')]
    if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError('registry listener ports must be nonzero u16 integers')
    if len(set(ports)) != len(ports):
        raise ValueError('registry listener ports must be distinct')
    return ports


def compact(data):
    return json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode()


def enrollment_grants(enrollment):
    (form, entries), = enrollment.items()
    if form == 'KeyList':
        return [['ed25519', key] for key in entries]
    if form != 'Grants':
        raise ValueError('unknown enrollment document form')
    grants = []
    for grant in entries:
        (role, subject), = grant.items()
        (kind, key), = subject.items()
        wire = [{'Ed25519': 'ed25519', 'MlDsa65': 'ml-dsa-65'}[kind], key]
        match role:
            case 'Owner':
                grants.append(['owner', wire])
            case 'Publisher':
                grants.append(['publisher', wire, None, ['publish']])
            case _:
                raise ValueError('unknown enrollment grant role')
    return grants


def write_enrollment(config, deploy):
    origin = deploy['trust']['origin']
    grants = enrollment_grants(deploy['enrollment'])
    body = compact(['hirsel-enroll-v1', origin, hostname(origin), grants])
    (config / 'enrollment.json').write_bytes(body)
    return body


def write_front(config, deploy, *, qualification=False):
    writer, mcp, discovery = ports(deploy)
    config.mkdir(exist_ok=True)
    (config / 'front.json').write_bytes(compact({
        'host': hostname(deploy['trust']['origin']),
        'writer': writer,
        'mcp': mcp,
        'discovery': discovery,
        'qualification': qualification,
        'ready_port': 8081,
    }))
    return write_enrollment(config, deploy)


def program(entry, root_limit, grants, dirs=()):
    """The build arguments of one program. Directories bind to its parameters in order."""
    return ['--entry', f'hirsel.ai/registry@1/{entry}', '--set', f'build.root_limit={root_limit}',
            *(word for grant in grants for word in ('--grant', grant)),
            *(word for path in dirs for word in ('--dir', path))]


def at(address, port):
    return f'{address} {port}-{port}'


def front(ports, config, assets, tunnel, accepts):
    """The deployed Front. Its public listener is a Unix socket in the tunnel directory."""
    connects = [f'Connect {at("127.0.0.1/32", port)}' for port in ports]
    net = ';'.join([f'UnixRoot tunnel {tunnel}', 'UnixListen tunnel origin.sock',
                    *accepts, *connects])
    return program('front/main', 2 * GIB, ['Stderr', 'Clock', 'Tasks', f'ReadOnlyDir={config}',
                                           f'ReadOnlyDir={assets}', f'Net={net}'])


def deployed(deploy, host):
    """Every service program of the image. The supervisor's grants are in its own manifest."""
    writer, mcp, discovery = ports(deploy)
    snapshot_host = hostname(deploy['storage']['endpoint'])
    writer_addr = at('127.0.0.1/32', writer)
    listens = f'Listen {at("127.0.0.1/32", mcp)};Listen {at("127.0.0.1/32", discovery)}'
    public_reads = ('Connect 0.0.0.0/0 443-443 public;Connect ::/0 443-443 public;'
                    f'Resolve {host};Tls {host} 443-443 System')
    # The writer's loopback port serves the guest; a release Machine reads the public origin.
    snapshots = (f'Net=Connect {writer_addr};{public_reads};'
                 f'Resolve *.{snapshot_host};Tls *.{snapshot_host} 443-443 System')
    snapshot_keys = ['Env=SNAPSHOT_ACCESS_KEY_ID',
                     'Secret:snapshot_secret=env:SNAPSHOT_SECRET_ACCESS_KEY kdf']
    service = ['Stderr', 'Clock', 'Tasks']
    config, projection = '/etc/hirsel/registry', '/data/projection'
    return {
        'registry_front': front(
            (writer, mcp, discovery), '/etc/hirsel/registry-front', '/opt/registry/assets',
            '/run/registry-tunnel',
            [f'Listen {at("0.0.0.0/0", 8081)}', f'Listen {at("::/0", 8081)}']),
        # The writer stages each admitted upload in its own private directory before the check.
        'writer': program('main/static_main', 4 * GIB, [
            *service, 'Compiler', 'Random',
            f'Net=Listen {writer_addr};Connect 0.0.0.0/0 1-65535 public;'
            'Connect ::/0 1-65535 public;Resolve *;Tls * 1-65535 System',
            'Env=AWS_ACCESS_KEY_ID',
            'Secret:bucket_secret=env:AWS_SECRET_ACCESS_KEY kdf',
            'Secret:release_signer=file:/run/registry-keys/log sign(ed25519)',
            'Secret:status_signer=file:/run/registry-keys/status sign(ed25519)',
        ], [config, '/var/cache/registry-stage']),
        # Discovery funds the projection writer and its replay work independently of the loop image.
        'discovery': program('discovery/main', 8 * GIB, [
            *service, 'Compiler', 'Random', f'Net={listens};Connect {writer_addr};{public_reads}',
        ], [config, projection]),
        'discovery_cli': program('discovery_cli/main', 4 * GIB, [
            *service, 'Compiler', 'Stdout', f'Net=Connect {writer_addr};{public_reads}',
        ], [config, projection]),
        'prepare_directory': program('directory_prepare/main', 4 * GIB, [
            *service, 'Compiler', 'Random', snapshots, *snapshot_keys,
        ], [config, projection]),
        'snapshot_length': program('directory_prepare/length', 4 * GIB, [
            *service, 'Random', 'Stdout', snapshots, *snapshot_keys,
        ], [config]),
    }


# The loopback Registry reaches 127.0.0.1 only and signs with throwaway keys in its state
# directory. Its relative directories name files there.
LOOPBACK = 'Net=Listen 127.0.0.1/32 0-65535;Connect 127.0.0.1/32 1-65535'
LOCAL = {
    'front': program('front/local_main', 2 * GIB, ['Stderr', 'Clock', 'Tasks', 'Random', LOOPBACK],
                     ['.', 'assets']),
    'writer': program('main/local_main', 8 * GIB, [
        'Stderr', 'Clock', 'Tasks', 'Compiler', 'Random', f'{LOOPBACK};Resolve 127.0.0.1',
    ], ['.', 'stage']),
    'discovery': program('discovery/main', 8 * GIB, [
        'Stderr', 'Clock', 'Tasks', 'Compiler', 'Random', LOOPBACK,
    ], ['config', 'projection']),
}


def build(hirsel, arguments, output, **options):
    return subprocess.run([hirsel, 'build', '.', '--frozen', '--package-store', 'core/vendor',
                           *arguments, '--output', output], cwd=ROOT, **options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('--host')
    parser.add_argument('--hirsel', type=Path, help='also build the programs into the image')
    parser.add_argument('--local', nargs='+', choices=LOCAL, metavar='PROGRAM',
                        help='build only these loopback programs')
    args = parser.parse_args()
    if args.local:
        if not args.hirsel:
            parser.error('--local needs --hirsel')
        for name in args.local:
            build(args.hirsel, LOCAL[name], args.image.resolve() / name, check=True)
        return
    deploy = read(args.source / 'config')
    host = hostname('https://' + args.host) if args.host else hostname(deploy['trust']['origin'])
    programs = deployed(deploy, host)
    config = args.image / 'config'
    config.mkdir(exist_ok=True)
    (config / 'registry.json').write_bytes((args.source / 'config/registry.json').read_bytes())
    (config / 'builtin-route.json').write_bytes(compact(deploy['trust']))
    write_front(args.image / 'front_config', deploy)
    if args.hirsel:
        for name, arguments in programs.items():
            build(args.hirsel, arguments, args.image.resolve() / name, check=True)


if __name__ == '__main__':
    main()
