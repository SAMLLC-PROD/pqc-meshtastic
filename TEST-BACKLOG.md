# Test backlog (run when the three boards arrive)

## T1: signed transaction over the mesh (Ron, 2026-12-05: "fun test to do")
- Testnet only (Ethereum Sepolia, XRP Testnet); never real funds, never a mainnet key on a test node.
- Classical first: a signed transfer signed offline on endpoint A, relayed A -> B (nRF52840 relay) -> C, broadcast by a
  gateway with internet; confirmation sent back over the mesh. Measure packets, airtime, end-to-end time, and staleness
  (ETH nonce/gas, XRP LastLedgerSequence).
- Then post-quantum: the same flow with an ML-DSA-87 signature (4,627 B) using the fragmentation / erasure-coding design
  from the split-path research (e.g. a a PQ-signing testnet transaction). Measure pieces, loss tolerance, airtime.
- License-free (Part 15) settings only; payments never on ham.
