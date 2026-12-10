"""Systematic Reed-Solomon erasure/error code over GF(2^8) (S3 §2, RFC 5510 family).

A message of k symbols per column defines the polynomial P of degree < k with P(x_j) = data_j at the k
systematic points x_0..x_{k-1}. Piece i carries P(x_i), x_i = alpha^i, i < 255. Any k pieces rebuild P (MDS).
Columns are independent: a piece of B bytes is B parallel codewords, which numpy handles as vectors.

Decoding:
  * erasures only: Lagrange interpolation from any k received pieces;
  * errors (forged pieces, S3 §5 option A): Gao's algorithm per column corrects up to floor((m - k) / 2) wrong
    pieces among m received. Beyond that it fails or mis-corrects; the ML-DSA-87 check above it catches both.
"""
import numpy as np

PRIM = 0x11D
EXP = [0] * 512
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= PRIM
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]
EXP_NP = np.array(EXP, dtype=np.uint8)
LOG_NP = np.array(LOG, dtype=np.int32)


def gmul(a, b):
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def ginv(a):
    if a == 0:
        raise ZeroDivisionError("GF(256) inverse of 0")
    return EXP[255 - LOG[a]]


def point(i):
    return EXP[i]


def vmul(c, v):
    """Scalar c times uint8 vector v in GF(256)."""
    if c == 0:
        return np.zeros_like(v)
    out = EXP_NP[(LOG_NP[v] + LOG[c]) % 255]
    out[v == 0] = 0
    return out


def lagrange_coeffs(xs, x):
    """Coefficients c_j with P(x) = sum_j c_j * P(xs[j]) for deg P < len(xs)."""
    cs = []
    for j, xj in enumerate(xs):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != j:
                num = gmul(num, x ^ xm)
                den = gmul(den, xj ^ xm)
        cs.append(gmul(num, ginv(den)))
    return cs


def encode(data_pieces, n):
    """data_pieces: k equal-length bytes. Returns n pieces (bytes); the first k are the data (systematic)."""
    k = len(data_pieces)
    if not k <= n <= 255:
        raise ValueError("need k <= n <= 255")
    cols = [np.frombuffer(p, dtype=np.uint8) for p in data_pieces]
    xs = [point(j) for j in range(k)]
    out = list(data_pieces)
    for i in range(k, n):
        acc = np.zeros_like(cols[0])
        for c, col in zip(lagrange_coeffs(xs, point(i)), cols):
            acc ^= vmul(c, col)
        out.append(acc.tobytes())
    return out


def decode_erasures(received, k):
    """received: {index: bytes}. Uses the first k (data indices first). Returns the k data pieces or None."""
    if len(received) < k:
        return None
    idx = sorted(received)[:k]
    xs = [point(i) for i in idx]
    cols = [np.frombuffer(received[i], dtype=np.uint8) for i in idx]
    out = []
    for t in range(k):
        if t in received:
            out.append(received[t])
            continue
        acc = np.zeros_like(cols[0])
        for c, col in zip(lagrange_coeffs(xs, point(t)), cols):
            acc ^= vmul(c, col)
        out.append(acc.tobytes())
    return out


# ---- polynomial helpers over GF(256), coefficient lists low -> high
def _trim(p):
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    return p


def _deg(p):
    return -1 if (len(p) == 1 and p[0] == 0) else len(p) - 1


def _add(a, b):
    n = max(len(a), len(b))
    return _trim([(a[i] if i < len(a) else 0) ^ (b[i] if i < len(b) else 0) for i in range(n)])


def _mul(a, b):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                if y:
                    out[i + j] ^= EXP[LOG[x] + LOG[y]]
    return _trim(out)


def _divmod(a, b):
    a = list(a)
    db = _deg(b)
    inv = ginv(b[db])
    q = [0] * max(1, len(a) - db)
    for i in range(len(a) - 1, db - 1, -1):
        c = a[i]
        if c:
            f = gmul(c, inv)
            q[i - db] = f
            for j in range(db + 1):
                if b[j]:
                    a[i - db + j] ^= gmul(f, b[j])
    return _trim(q), _trim(a[:db] if db > 0 else [0])


def _eval(p, x):
    y = 0
    for c in reversed(p):
        y = gmul(y, x) ^ c
    return y


def _interpolate(xs, ys):
    """Newton form -> coefficients, degree < len(xs)."""
    n = len(xs)
    coef = list(ys)
    for j in range(1, n):
        for i in range(n - 1, j - 1, -1):
            coef[i] = gmul(coef[i] ^ coef[i - 1], ginv(xs[i] ^ xs[i - j]))
    p = [coef[-1]]
    for i in range(n - 2, -1, -1):
        p = _add(_mul(p, [xs[i], 1]), [coef[i]])
    return p


def gao_decode(xs, ys, k):
    """Gao (2003) decoder for one column. Returns (poly, error positions) or None on failure."""
    m = len(xs)
    g0 = [1]
    for x in xs:
        g0 = _mul(g0, [x, 1])
    g1 = _interpolate(xs, ys)
    r0, r1, v0, v1 = g0, g1, [0], [1]
    while _deg(r1) >= (m + k) / 2:
        q, r = _divmod(r0, r1)
        r0, r1 = r1, r
        v0, v1 = v1, _add(v0, _mul(q, v1))
    f, rem = _divmod(r1, v1)
    if _deg(rem) >= 0 or _deg(f) >= k:
        return None
    errs = [i for i, (x, y) in enumerate(zip(xs, ys)) if _eval(f, x) != y]
    if len(errs) > (m - k) // 2:
        return None
    return f, errs


def decode(received, k):
    """Error-and-erasure decode. received: {index: bytes}, possibly with forged pieces.

    Returns (data pieces, set of piece indices judged bad) or (None, set()) on failure.
    Fast path: rebuild from k pieces and check every other piece against it. Only if a piece disagrees run Gao per
    column, then rebuild from the pieces no column flagged.
    """
    if len(received) < k:
        return None, set()
    data = decode_erasures(received, k)
    idx = sorted(received)
    full = dict(zip(range(k), data))
    if _consistent(full, received, k):
        return data, set()
    xs = [point(i) for i in idx]
    width = len(received[idx[0]])
    arr = np.stack([np.frombuffer(received[i], dtype=np.uint8) for i in idx])
    # Locate wrong pieces from a few columns first (a forged piece differs in almost every column), then rebuild
    # from the rest and check every column; fall back to all columns if that check fails.
    for cols in (range(min(4, width)), range(width)):
        bad = set()
        for c in cols:
            res = gao_decode(xs, [int(v) for v in arr[:, c]], k)
            if res is None:
                return None, set()
            bad.update(idx[e] for e in res[1])
        good = {i: received[i] for i in idx if i not in bad}
        if len(good) < k or len(bad) > (len(idx) - k) // 2:
            return None, bad
        data = decode_erasures(good, k)
        if _consistent(dict(zip(range(k), data)), good, k):
            return data, bad
    return None, bad


def _consistent(data_map, received, k):
    data = [data_map[j] for j in range(k)]
    xs = [point(j) for j in range(k)]
    cols = [np.frombuffer(p, dtype=np.uint8) for p in data]
    for i, piece in received.items():
        if i < k:
            if piece != data[i]:
                return False
            continue
        acc = np.zeros_like(cols[0])
        for c, col in zip(lagrange_coeffs(xs, point(i)), cols):
            acc ^= vmul(c, col)
        if acc.tobytes() != piece:
            return False
    return True
