"""FIPS 204 ML-DSA-65 key generation and deterministic pure signing, for law fixtures only.

Written from FIPS 204 (Algorithms 1, 2, 6, 7 and their helpers) and independent of every
Hirsel implementation. `self_check` proves it against NIST's ACVP vectors under
core/core/tests/vectors/mldsa65/acvp: keyGen tgId 2 and the deterministic external pure
sigGen group tgId 3, whose expected signatures it must reproduce byte for byte.

Not constant time and not for real keys.
"""

import hashlib
import json
import pathlib

Q = 8380417
D = 13
TAU = 49
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
K = 6
L = 5
ETA = 4
BETA = TAU * ETA
OMEGA = 55
C_TILDE = 48

ACVP = pathlib.Path(__file__).resolve().parents[3] / "core/tests/vectors/mldsa65/acvp"


def _bit_reverse(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, _bit_reverse(i), Q) for i in range(256)]


def ntt(w):
    a = list(w)
    k = 0
    length = 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            k += 1
            z = ZETAS[k]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def intt(w):
    a = list(w)
    k = 256
    length = 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            k -= 1
            z = -ZETAS[k]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = z * (t - a[j + length]) % Q
        length *= 2
    return [x * 8347681 % Q for x in a]


def shake256(data, n):
    return hashlib.shake_256(data).digest(n)


def centered(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def pack(values, bits):
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (i * bits)
    return acc.to_bytes(len(values) * bits // 8, "little")


def unpack(data, bits, count=256):
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(count)]


def expand_a(rho):
    rows = []
    for r in range(K):
        row = []
        for s in range(L):
            stream = hashlib.shake_128(rho + bytes([s, r])).digest(3 * 1024)
            poly = []
            at = 0
            while len(poly) < 256:
                c = stream[at] | stream[at + 1] << 8 | (stream[at + 2] & 0x7F) << 16
                at += 3
                if c < Q:
                    poly.append(c)
            row.append(poly)
        rows.append(row)
    return rows


def bounded(seed):
    stream = shake256(seed, 1024)
    poly = []
    for byte in stream:
        for z in (byte & 15, byte >> 4):
            if z < 9 and len(poly) < 256:
                poly.append((ETA - z) % Q)
    assert len(poly) == 256
    return poly


def power2round(r):
    r0 = r % (1 << D)
    if r0 > 1 << (D - 1):
        r0 -= 1 << D
    return (r - r0) >> D, r0


def decompose(r):
    r %= Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def key_gen(seed):
    """FIPS 204 Algorithm 6: (pk, sk) from the 32-byte seed."""
    h = shake256(seed + bytes([K, L]), 128)
    rho, rho_prime, key = h[:32], h[32:96], h[96:]
    a = expand_a(rho)
    s1 = [bounded(rho_prime + bytes([r, 0])) for r in range(L)]
    s2 = [bounded(rho_prime + bytes([L + r, 0])) for r in range(K)]
    s1_hat = [ntt(p) for p in s1]
    t1, t0 = [], []
    for r in range(K):
        acc = [0] * 256
        for s in range(L):
            acc = add(acc, mul(a[r][s], s1_hat[s]))
        t = add(intt(acc), s2[r])
        pairs = [power2round(x) for x in t]
        t1.append([p[0] for p in pairs])
        t0.append([p[1] for p in pairs])
    pk = rho + b"".join(pack(p, 10) for p in t1)
    tr = shake256(pk, 64)
    sk = rho + key + tr
    sk += b"".join(pack([(ETA - centered(x)) for x in p], 4) for p in s1 + s2)
    sk += b"".join(pack([(1 << (D - 1)) - x for x in p], D) for p in t0)
    return pk, sk


def sample_in_ball(c_tilde):
    stream = shake256(c_tilde, 8 + 1024)
    signs = int.from_bytes(stream[:8], "little")
    c = [0] * 256
    at = 8
    for i in range(256 - TAU, 256):
        while stream[at] > i:
            at += 1
        j = stream[at]
        at += 1
        c[i] = c[j]
        c[j] = Q - 1 if signs >> (i + TAU - 256) & 1 else 1
    return c


def sign(sk, message, context=b""):
    """FIPS 204 Algorithm 2 with the deterministic variant's all-zero `rnd`."""
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    at = 128
    s1, s2, t0 = [], [], []
    for out, count in ((s1, L), (s2, K)):
        for _ in range(count):
            out.append([(ETA - v) % Q for v in unpack(sk[at : at + 128], 4)])
            at += 128
    for _ in range(K):
        t0.append([((1 << (D - 1)) - v) % Q for v in unpack(sk[at : at + 416], D)])
        at += 416
    assert at == len(sk) == 4032
    a = expand_a(rho)
    s1_hat = [ntt(p) for p in s1]
    s2_hat = [ntt(p) for p in s2]
    t0_hat = [ntt(p) for p in t0]
    mu = shake256(tr + bytes([0, len(context)]) + context + message, 64)
    rho_pp = shake256(key + bytes(32) + mu, 64)
    kappa = 0
    while True:
        y = []
        for r in range(L):
            raw = shake256(rho_pp + (kappa + r).to_bytes(2, "little"), 640)
            y.append([(GAMMA1 - v) % Q for v in unpack(raw, 20)])
        kappa += L
        y_hat = [ntt(p) for p in y]
        w = []
        for r in range(K):
            acc = [0] * 256
            for s in range(L):
                acc = add(acc, mul(a[r][s], y_hat[s]))
            w.append(intt(acc))
        w1 = [[decompose(x)[0] for x in p] for p in w]
        c_tilde = shake256(mu + b"".join(pack(p, 4) for p in w1), C_TILDE)
        c_hat = ntt(sample_in_ball(c_tilde))
        z = [add(y[s], intt(mul(c_hat, s1_hat[s]))) for s in range(L)]
        if max(abs(centered(x)) for p in z for x in p) >= GAMMA1 - BETA:
            continue
        r_low = [sub(w[r], intt(mul(c_hat, s2_hat[r]))) for r in range(K)]
        if max(abs(decompose(x)[1]) for p in r_low for x in p) >= GAMMA2 - BETA:
            continue
        ct0 = [intt(mul(c_hat, t0_hat[r])) for r in range(K)]
        if max(abs(centered(x)) for p in ct0 for x in p) >= GAMMA2:
            continue
        hint = bytearray(OMEGA + K)
        index = 0
        for r in range(K):
            for j in range(256):
                with_ct0 = (r_low[r][j] + ct0[r][j]) % Q
                if decompose(r_low[r][j])[0] != decompose(with_ct0)[0]:
                    if index == OMEGA:
                        index += 1
                        break
                    hint[index] = j
                    index += 1
            if index > OMEGA:
                break
            hint[OMEGA + r] = index
        if index > OMEGA:
            continue
        packed_z = b"".join(pack([GAMMA1 - centered(x) for x in p], 20) for p in z)
        return c_tilde + packed_z + bytes(hint)


def _group(mode, part, tg_id):
    path = ACVP / f"ML-DSA-{mode}-FIPS204" / f"{part}.json"
    for group in json.loads(path.read_text())["testGroups"]:
        if group["tgId"] == tg_id:
            return {t["tcId"]: t for t in group["tests"]}
    raise ValueError(f"{path}: no group {tg_id}")


def acvp_key(tc_id=26):
    """ACVP keyGen tgId 2: the case's seed and the public key NIST derives from it."""
    seed = bytes.fromhex(_group("keyGen", "prompt", 2)[tc_id]["seed"])
    expected = _group("keyGen", "expectedResults", 2)[tc_id]
    return seed, bytes.fromhex(expected["pk"]), bytes.fromhex(expected["sk"])


def self_check():
    seed, pk, sk = acvp_key()
    if key_gen(seed) != (pk, sk):
        raise AssertionError("ML-DSA-65 key generation disagrees with ACVP keyGen tgId 2")
    prompts = _group("sigGen", "prompt", 3)
    expected = _group("sigGen", "expectedResults", 3)
    for tc_id in sorted(prompts)[:3]:
        case = prompts[tc_id]
        made = sign(
            bytes.fromhex(case["sk"]),
            bytes.fromhex(case["message"]),
            bytes.fromhex(case["context"]),
        )
        if made.hex().upper() != expected[tc_id]["signature"].upper():
            raise AssertionError(f"ML-DSA-65 signing disagrees with ACVP sigGen tcId {tc_id}")


if __name__ == "__main__":
    self_check()
    print("ML-DSA-65 fixture signer reproduces the ACVP vectors")
