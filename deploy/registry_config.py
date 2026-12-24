"""Project registry.json into the files of a registry image, and build the Registry's programs."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
# The programs that read the public origin. The build refuses a missing or an unused host.
HOST_READERS = ('discovery', 'discovery_cli', 'prepare_directory', 'snapshot_length')
DEPLOYED = ('supervisor', 'registry_front', 'writer', *HOST_READERS)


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


def build(hirsel, programs, output, *options, approve=None, review=True):
    """Build these programs of app.hirsel into `output`. An App build writes only below the
    checkout, so each executable moves from there. No program ships a helper beside it.

    The operator approves the grants of a deployed image, at a terminal or by the digest that the
    refused build prints. A check on this machine passes `review=False`.
    """
    (ROOT / '.hirsel-core').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / '.hirsel-core') as stage:
        command = [hirsel, 'build', 'app.hirsel', '--frozen', '--package-store', 'core/vendor',
                   *(word for name in programs for word in ('--member', name)), *options,
                   '-o', Path(stage).relative_to(ROOT)]
        if not review:
            asked = subprocess.run([*command, '--json'], cwd=ROOT, stdout=subprocess.PIPE)
            result = json.loads(asked.stdout)['result'] or {}
            approve = result.get('review', {}).get('digest')
        if approve:
            command += ['--approve', approve]
        subprocess.run(command, cwd=ROOT, check=True)
        for name in programs:
            shutil.move(Path(stage) / name / name, output / name.removeprefix('local_'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('--host')
    parser.add_argument('--hirsel', type=Path, help='also build the programs into the image')
    parser.add_argument('--approve', help='the digest of the grants you reviewed')
    parser.add_argument('--local', nargs='+', choices=('front', 'writer', 'discovery'),
                        help='build only these loopback programs')
    args = parser.parse_args()
    if args.local:
        if not args.hirsel:
            parser.error('--local needs --hirsel')
        build(args.hirsel, [f'local_{name}' for name in args.local], args.image, review=False)
        return
    deploy = read(args.source / 'config')
    host = hostname('https://' + args.host) if args.host else hostname(deploy['trust']['origin'])
    config = args.image / 'config'
    config.mkdir(exist_ok=True)
    (config / 'registry.json').write_bytes((args.source / 'config/registry.json').read_bytes())
    (config / 'builtin-route.json').write_bytes(compact(deploy['trust']))
    write_front(args.image / 'front_config', deploy)
    if args.hirsel:
        build(args.hirsel, DEPLOYED, args.image, *(
            word for name in HOST_READERS for word in ('--set', f'program.{name}.host={host}')
        ), approve=args.approve)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
