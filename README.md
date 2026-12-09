# Public Key Exposure Classification

Reference implementation and test vectors for [BIP 362 version 0.8.1](bip-0362.md), which assigns
a Bitcoin output one of four exposure levels with respect to an adversary holding a
cryptographically relevant quantum computer (CRQC). The draft was assigned BIP number 362 in
[bitcoin/bips#2294](https://github.com/bitcoin/bips/pull/2294), but it is not a ratified
standard.

Discussion is on the [Bitcoin Development Mailing List](https://groups.google.com/g/bitcoindev)
and [Delving Bitcoin](https://delvingbitcoin.org/t/2866). Corrections and objections are welcome
as issues here or replies there.

## Levels

See [BIP 362](bip-0362.md) for the full rules.

| Level | When | Action (Appendix A) |
| --- | --- | --- |
| `EXPOSED_AT_REST` | A P2PK, P2MS or P2TR output contains a public key, confirmed history discloses the output, or its P2PKH, P2WPKH, P2SH or P2WSH `scriptPubKey` has a confirmed spend. | `MIGRATE` |
| `EXPOSED_ON_SPEND` | A recognized hash-committed output is not `EXPOSED_AT_REST` after checking all confirmed transactions. | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | The output type requires a post-quantum signature for every spend. No type in BIP 362 qualifies. | `NONE` |
| `UNDETERMINED` | The output type is unknown or the evidence establishes no other level. | `MIGRATE` |

## Usage

```python
from exposure_classification import ChainEvidence, classify

p2pkh = bytes.fromhex("76a914" + "89abcdef" * 5 + "88ac")

classify(p2pkh, ChainEvidence(own_spend_count=0, complete=True))
# Level.EXPOSED_ON_SPEND: nothing in the evidence exposes it

classify(p2pkh, ChainEvidence(own_spend_count=3))
# Level.EXPOSED_AT_REST: a confirmed spend of this script published its key

classify(p2pkh, ChainEvidence(own_spend_count=0))
# Level.UNDETERMINED: the key may have been published under another script
```

`extract_evidence` collects the published keys, revealed scripts and revealed leaves of one
confirmed transaction, whether or not the rules of the spent output's type were in force when it
was confirmed. For P2SH it searches scriptSig pushes and small-integer items from last to first
for a matching HASH160. For native or nested P2WSH it checks the last witness element against
the SHA256 program. Taproot and P2MR leaves are found by script-path witness shape. Extraction
does not execute scripts.

```python
from exposure_classification import extract_evidence

evidence = extract_evidence(tx, prevout_scripts, bip360_active=evaluated_block_bip360_active)
```

`extract_evidence` returns the evidence of that one transaction, with `own_spend_count` unset and
`complete=False`. To classify against several transactions, build one `ChainEvidence` from the
union of their `published_keys`, `revealed_scripts` and `revealed_leaves`, and set
`own_spend_count`, `complete` and `bip360_active` yourself. `classify` counts the keys in
`revealed_scripts` and `revealed_leaves` as published, whether or not `published_keys` lists them;
the vectors C73 to C75 rely on this.

Supply only confirmed best-chain data through the evaluated block. Set `complete=True` only
when the derived condition has been checked against every confirmed transaction through that
block. `own_spend_count` counts confirmed spends of the exact `scriptPubKey`. P2MR requires a
revealed leaf match for `EXPOSED_AT_REST`, and every revealed leaf counts: under current
consensus rules no leaf can require a post-quantum signature. Without a revealed leaf match, a
positive count leaves P2MR `UNDETERMINED` with incomplete history and `EXPOSED_ON_SPEND` with
complete history. A zero count alone leaves a hash-committed output `UNDETERMINED`. Extraction
does not validate transactions; give it only valid confirmed transactions and their actual
prevout scripts.

An address index can miss published keys in P2PK and bare multisig outputs. Address history
alone cannot establish `EXPOSED_ON_SPEND`. Query a published-key index where available.

Set `bip360_active` to the evaluated block's state in `extract_evidence` or `ChainEvidence`.
It only affects `p2mr_pre_activation`, returned alongside the level by `classify_output`.

## Conventions where BIP 362 leaves a choice open

- Valid SEC keys count in script pushes, revealed script pushes and witness elements. Valid P2TR output keys and control-block internal keys count as x-only keys. In P2TR and P2MR script-path spends, every 32-byte leaf push or witness argument that is a valid x-coordinate counts as a published x-only key. The x-only scan skips the annex and can include data that was never used as a key.
- Script decoding continues past `OP_SUCCESSx` and stops at the first incomplete instruction. A pushed item or witness element is decoded as a script only if it is a revealed script or leaf.
- P2PK consists of one key push of 33 or 65 bytes and `OP_CHECKSIG`. Bare multisig consists of a small-integer `m`, exactly `n` key pushes of 33 or 65 bytes each, a small-integer `n`, and `OP_CHECKMULTISIG`, with `0 <= m <= n <= 16`. Key pushes in both may use any push opcode (direct, `OP_PUSHDATA1`, `OP_PUSHDATA2` or `OP_PUSHDATA4`).

## Running the vectors

```
python3 exposure_classification.py
```

Among its fixtures the runner checks the 24 vectors of the BIP document (11 script and 13
history) and reports how many match `bip-0362.md`. [`test_vectors.json`](test_vectors.json)
contains the vectors for other implementations. History rows 7 and 10 of the BIP are tagged on
classifications of `E-y` and row 8 on `E-i`, whose transactions reveal the leaves those rows
depend on; `H17`, `H14` and `H11` repeat these rows without a `bip` field.

Extraction vectors are transaction-shaped parser fixtures: their signatures are not valid and
their Taproot output keys do not commit to their control blocks. They are not valid confirmed
transactions. The truncated-push vector tests defensive parsing beyond the specification.

## License

BSD-2-Clause OR CC0-1.0, at your option. The test vectors are additionally placed under CC0-1.0.
