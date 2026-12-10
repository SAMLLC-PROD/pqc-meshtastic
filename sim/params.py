"""Design constants from packs/split (S1-S4) and DECISIONS.md D1-D7.

Every number here is quoted from the packs; the source is in the comment.
"""

# S1 §2.1 / D3: TESLA chain and MAC
CHAIN_KEY = 48          # full SHA-384 output (S1 §5)
TAG = 24                # HMAC-SHA-384 truncated to 192 bits (D3)
SELECTOR = 9            # version/flags 1 + epoch low 16 bits 2 + interval 2 + anchor hash prefix 4 (S4 Table S4.1)
ASSEMBLY = SELECTOR + TAG   # 33 B per mesh packet (S4 Table S4.1 core total)
VERSION = 1

# S1 §2.2: anchor message
ANCHOR_BODY = 109
MLDSA87_PK = 2592       # FIPS 204 Table 2
MLDSA87_SIG = 4627      # FIPS 204 Table 2
ANCHOR_TOTAL = ANCHOR_BODY + MLDSA87_SIG   # 4,736 B
FINGERPRINT = 32        # SHA-384 of the public key, truncated

# S3 §3 / S7: pieces. One piece fills one 227 B Meshtastic fragment on a private portnum.
FRAG_APP = 227
PIECE_HDR = 8           # anchor id 4, piece index 2, k 1, flags 1 (S3 §3)
PIECE_DATA = FRAG_APP - PIECE_HDR   # 219 B: the whole 4,736 B anchor in k = 22 (see SIM-V0-REPORT.md §3)
K_PIECES = 22
MAX_PIECES = 255        # RS over GF(2^8)

# S4 Table S4.1 / S1 §2.3 Option B
KEY_PACKET = 75         # frame bytes: 16 header + 8 protobuf + 3 index + 48 key
MESH_HEADER = 16
PROTO_OVH = 8

# S1 §5, S2 §7: recommended timing
T_INT = 10.0            # s
EPOCH = 86400.0         # 24 h
DELTA_DESIGN = 1.0      # δ budget used to choose d (S2 §3: "A 1 s clock bound is enough")
RHO = 50e-6             # crystal tolerance until measured (S2 §7)

# split.py rebroadcast model
CWMIN, CWMAX = 3, 8
