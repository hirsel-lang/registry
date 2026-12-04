"""Project registry.json into the files and grants needed by a registry image."""

import argparse
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('--host')
    args = parser.parse_args()
    deploy = read(args.source / 'config')
    host = hostname('https://' + args.host) if args.host else hostname(deploy['trust']['origin'])
    writer, mcp, discovery = ports(deploy)
    snapshot_host = hostname(deploy['storage']['endpoint'])
    config = args.image / 'config'
    config.mkdir(exist_ok=True)
    (config / 'registry.json').write_bytes((args.source / 'config/registry.json').read_bytes())
    (config / 'builtin-route.json').write_bytes(compact(deploy['trust']))
    write_front(args.image / 'front_config', deploy)
    print(writer, mcp, discovery, host, snapshot_host)


if __name__ == '__main__':
    main()
