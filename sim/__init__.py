"""Host-side simulator of the split-path PQ authentication design (packs/split, DECISIONS D1-D7).

Modules: params (constants), tesla (chain, MAC, selector), mldsa (ML-DSA-87 wrapper), anchor (anchor message and
RS-coded pieces), rs (Reed-Solomon over GF(2^8)), clock (time bound, nonce sync), channel (loss, hops, airtime),
node (sender and receiver), experiments, attacks, report (writes SIM-V0-REPORT.md).
"""
