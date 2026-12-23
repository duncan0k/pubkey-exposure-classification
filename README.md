# Public Key Exposure Classification

Reference implementation and test vectors for [BIP 362](bip-0362.md), which assigns an unspent
Bitcoin output one of four exposure levels with respect to an adversary who can compute discrete
logarithms on `secp256k1`, for example with a cryptographically relevant quantum computer. BIP 362
is a draft under review in
[bitcoin/bips#2294](https://github.com/bitcoin/bips/pull/2294). It is not a ratified standard and
its rules can still change. The draft has no version number: `v0.9.0` is a release of this
repository, which implements the `bip-0362.md` next to this file.

Discussion is on the [Bitcoin Development Mailing List](https://groups.google.com/g/bitcoindev)
and [Delving Bitcoin](https://delvingbitcoin.org/t/2866). Corrections and objections are welcome
as issues here or replies there.

## Levels

See [BIP 362](bip-0362.md) for the rules and the order in which they apply. In short:

| Level | When | Action (Appendix A) |
| --- | --- | --- |
| `EXPOSED_AT_REST` | A P2PK, bare multisig or P2TR output contains a valid public key; a published key hashes to the commitment of a P2PKH, P2WPKH or P2SH-P2WPKH output; a revealed script or leaf that has a key reference matches a P2SH, P2WSH or P2MR output; or a P2PKH or P2WPKH `scriptPubKey` has a confirmed spend. | `MIGRATE` |
| `EXPOSED_ON_SPEND` | A P2PKH, P2WPKH, P2SH, P2WSH or P2MR output for which complete history shows none of the above, and no revealed script or leaf matching it. | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | The consensus rules of the output's type require a post-quantum signature on every spending path. No type in BIP 362 qualifies. | `NONE` |
| `UNDETERMINED` | Everything else: a type that BIP 362 does not classify, a `5220{32}` output where the P2MR consensus rules are not enforced, a P2PK, bare multisig or P2TR output without a valid public key, incomplete history, or an output matched only by revealed scripts or leaves without a key reference. | `VERIFY` |

## Usage

```python
from exposure_classification import ChainEvidence, classify

p2pkh = bytes.fromhex("76a914" + "89abcdef" * 5 + "88ac")

classify(p2pkh, ChainEvidence(own_spend_count=0, complete=True))
# Level.EXPOSED_ON_SPEND: complete history, nothing published matches

classify(p2pkh, ChainEvidence(own_spend_count=3))
# Level.EXPOSED_AT_REST: a confirmed spend of this script published its key

classify(p2pkh, ChainEvidence(own_spend_count=0))
# Level.UNDETERMINED: the key may have been published under another script
```

`extract_evidence` collects the published keys, revealed scripts and revealed leaves of one
confirmed transaction. It does not execute scripts or check signatures.

```python
from exposure_classification import extract_evidence

evidence = extract_evidence(tx, prevout_scripts, bip360_active=evaluated_block_bip360_active)
```

Here `tx` is the serialized transaction and `prevout_scripts` lists the `scriptPubKey` that each
input spends, all as `bytes`, with `None` for a coinbase input.

It returns the evidence of that one transaction, with `own_spend_count` unset and
`complete=False`, and raises `ValueError` on a malformed serialization. It takes no keys from
`prevout_scripts`, because the transactions that created those outputs published them; if you do
not extract those transactions as well, add those keys yourself. To classify against several
transactions, build one `ChainEvidence` from the union of their `published_keys`,
`revealed_scripts` and `revealed_leaves`, and set `own_spend_count`, `complete` and
`bip360_active` yourself:

- Supply only confirmed best-chain data up to the evaluated block, with the actual prevout
  scripts. Extraction does not validate transactions.
- Merge the raw keys, scripts and leaves, not results computed per transaction: whether a script
  has a key reference can depend on a key published elsewhere.
- `own_spend_count` and `complete` belong to one target `scriptPubKey`. The count is the number of
  confirmed spends of that exact script, and it classifies P2PKH and P2WPKH outputs only. Set
  `complete=True` only when every confirmed transaction up to the evaluated block has been
  checked; the history of one address is not enough. For P2PKH and P2WPKH outputs that includes
  looking for own-spends: `complete=True` with a count of `None` is read as no such spend.
- Set `bip360_active` to whether the P2MR consensus rules are enforced at the evaluated block.
  When it is false, every `5220{32}` output is `UNDETERMINED`; `classify_output` reports this
  case as `p2mr_pre_activation`.

The library does not choose the best chain, verify completeness or display anything. Those parts
of BIP 362, including the notice required where levels are displayed, are left to the caller.

## Running the vectors

```
python3 exposure_classification.py
```

The runner checks the 286 vectors in [`test_vectors.json`](test_vectors.json): 14 script, 21
history, 182 classification and 69 extraction vectors, with 537 level assertions between them. It
also regenerates the file's content from code and compares the two. When `bip-0362.md` is next to
the script, it checks that the 27 vectors printed in the BIP (12 script, 15 history) agree with
their counterparts in the file: description and level for all of them, and script bytes for the
script vectors.

## Vector file format

`test_vectors.json` is meant for other implementations. BIP 362 does not define this format; the
conventions below belong to this repository.

The top level holds `schema_version`, `release` (the release of this repository that produced the
file), `_license`, four arrays of vectors, two arrays of notes and `appendix_a_actions`, which
repeats the action keys of the informative Appendix A.

Scripts, keys and hashes are lowercase hex strings; the empty byte string is `""`. Levels are
written with their full names.

`script_vectors`, `history_vectors` and `classification_vectors` have one shape:

| Field | Meaning |
| --- | --- |
| `id` | Identifier (`S..`, `H..`, `C..`). |
| `description` | One line of text. |
| `script_pubkey` | The `scriptPubKey` of the output. |
| `evidence` | The chain evidence up to the evaluated block, described below. |
| `expected` | The required level. |
| `bip` | Present on the vector chosen to stand for a vector printed in the BIP: `script-NN` is entry `NN` of its script list, `history-NN` is row `NN` of its history table. |
| `classifications` | Optional. Further `{script_pubkey, expected}` targets, judged against the same evidence, count and `complete` flag included. |
| `expected_p2mr_pre_activation` | Optional. A diagnostic of this implementation, not a requirement of BIP 362: `true` when the script is `5220{32}` and `bip360_active` is `false`. |

`evidence` has these fields:

| Field | Meaning |
| --- | --- |
| `published_keys` | Published public keys, in any of the four encodings. Entries that are not valid keys are ignored. |
| `revealed_scripts` | Revealed redeem scripts and witness scripts. |
| `revealed_leaves` | Revealed leaves as `{version, script, path}`: the leaf version as an even integer from 0 to 254, the leaf script, and the Merkle path as a list of 0 to 128 hashes of 32 bytes, from the leaf upwards. |
| `own_spend_count` | The number of confirmed spends of outputs with this `script_pubkey`: a non-negative integer, or `null` when no count is given. It affects P2PKH and P2WPKH outputs only; for these, `complete` with a `null` count means that there is no such spend. |
| `complete` | Whether history is complete for the output. |
| `bip360_active` | Whether the P2MR consensus rules are enforced at the evaluated block. |

Keys that revealed scripts and leaves publish under the rules of BIP 362 count even when
`published_keys` omits them, as in `C73` to `C75`. A revealed script or leaf script that is
as a whole a SEC encoding publishes that key, because it is itself a `scriptSig` push or a witness
item (`C75`, `E-ac`); `C85` shows that such a script still has no key reference.

`extraction_vectors` exercise the byte-level rules on a serialized transaction:

| Field | Meaning |
| --- | --- |
| `id`, `description` | As above (`E-..`). |
| `tx` | A transaction in network serialization, with the marker, flag and witness stacks of BIP 144 when it has witness data. |
| `prevout_scripts` | The `scriptPubKey` spent by each input, by input position; `null` for a coinbase input and only there. |
| `bip360_active` | As above. |
| `expected_evidence` | What the transaction publishes and reveals, in the shape of `evidence`. Each published key appears once, as its 32-byte x-coordinate, and each revealed script once. The order of `published_keys` and of `revealed_scripts` is not significant; `revealed_leaves` has one entry per input that reveals a leaf, in input order. `own_spend_count` is `null` and `complete` is `false`. |
| `classifications` | `{script_pubkey, expected}` targets, judged against the extracted evidence alone. A target chosen to stand for a history row of the BIP also carries `bip` and `description`. |
| `classification_complete` | Optional, `false` when absent. When `true`, the targets are judged as if history were complete. |

About the extraction fixtures:

- They are transaction-shaped parser fixtures, not valid confirmed transactions. Most have no
  outputs, so a parser has to accept an output count of zero. Their signatures are not valid, their
  Taproot and P2MR outputs need not commit to the leaves that spend them, and several inputs can
  name the same placeholder outpoint.
- `expected_evidence` takes no keys from `prevout_scripts`: the transactions that created those
  outputs published them. No expected level depends on leaving them out.
- The fixture transaction is not counted as a spend when its targets are judged, so
  `own_spend_count` stays `null`.
- History rows 7 and 10 of the BIP are tagged on targets of `E-y`, and row 8 on a target of `E-i`,
  because those transactions reveal the leaves the rows depend on. `H17`, `H14` and `H11` repeat
  the three rows without a `bip` field.

## Changes from `v0.8.1`

Rules:

- A revealed script or leaf exposes the outputs it matches only if it has a key reference: a push
  of a public key, or of the hash of a published one, and a signature opcode after it (the BIP
  lists the encodings and opcodes that count). A leaf also needs leaf version `0xc0` and no
  `OP_SUCCESSx` opcode. An output matched only by scripts or leaves without a key reference is
  `UNDETERMINED`. This replaces the post-quantum leaf exception and the special case for a tree of
  depth zero. It changes `H06`, `E-w` (target 3) and `E-ad` (target 1), which were
  `EXPOSED_AT_REST`.
- A positive spend count classifies P2PKH and P2WPKH outputs only. This changes `C55` and `C58`,
  which were `EXPOSED_AT_REST`. With complete history in which nothing matches it, a P2SH or P2WSH
  output is now `EXPOSED_ON_SPEND` even if its count is positive (`C84`, `C169`).
- An output is classified as P2MR only where the P2MR consensus rules are enforced. This changes
  `S11` and `C64`, which were `EXPOSED_ON_SPEND`, and `C72` and `E-m` (target 2), which were
  `EXPOSED_AT_REST`.
- For P2PKH and P2WPKH outputs, complete history now includes a check for own-spends.
- The action key for `UNDETERMINED` is `VERIFY`; it was `MIGRATE`. The level alone is no longer a
  reason to move funds, so software that moves such outputs by default should stop doing so.
- Software that displays levels to a user has to state in the same view that they reflect chain
  data only, and that a public key disclosed out of band is open to offline key recovery whatever
  level is shown. No vector covers this; see "Out-of-Band Disclosure" in the BIP.

Nine expectations among the 145 vectors of `v0.8.1` changed, all to `UNDETERMINED`: the ones named
above, without `C84` and `C169`, which are new.

If you implemented 0.8.1:

- An index that stores only the hashes of revealed scripts or leaves is no longer enough. It also
  has to tell which of them have a key reference, and a script that pushes a key hash can gain one
  later, when that key is published. Until the index can tell, assign `UNDETERMINED` unless other
  evidence establishes `EXPOSED_AT_REST`.
- A spend count no longer settles the level of a P2SH or P2WSH output. Extract what its spends
  publish and reveal, and classify from that together with the keys and scripts from other
  transactions.
- The BIP has no version number any more. It asks implementations to state in their reports the
  evaluated block and the revision they follow: name a release of this repository or a commit of
  `bip-0362.md`. It also asks them to report the cause when a level is `UNDETERMINED` because
  history is incomplete.
- The extraction rules and output templates that this README used to list are now in the BIP. Its
  history table has a new first column with the row number.
- The file keeps `schema_version` 1: no field was removed or renamed. The top-level fields `release`
  and `evidence_notes` are new. In the first three arrays, 41 vectors now carry further targets in
  `classifications`; in `v0.8.1` only `H05` did. A runner that reads only `expected` skips them.
- `ChainEvidence` raises `TypeError` when `complete` or `bip360_active` is not a `bool` or
  `own_spend_count` is not an `int` or `None`, `RevealedLeaf` rejects a Merkle path of more than
  128 hashes, and `extract_evidence` raises `ValueError` when the prevout script of a non-coinbase
  input is missing.
- In `ChainEvidence`, `p2sh_matches`, `p2wsh_matches` and `p2mr_matches` now hold only the hashes of
  scripts and leaves that have a key reference. The new `p2sh_revealed`, `p2wsh_revealed` and
  `p2mr_revealed` hold those of every revealed script and leaf.

Other changes to existing vectors, none of which changes a level:

- `E-z` now uses a 253-byte leaf that has a key reference, so that it keeps testing the
  `CompactSize` encoding of the leaf length.
- `H19` sets `bip360_active`, so that it keeps testing the spend count.
- The target of `E-x-wpkh` is the P2PKH output for the same key.
- The descriptions of `S11`, `S13`, `S14`, `H06`, `H13`, `H14`, `H15`, `H18`, `C51`, `C54`, `C57`,
  `C60`, `C63` and `C72` were reworded, and with `H14` the tagged target of `E-y`.
  `extraction_notes` was rewritten.

There are 141 new vectors: `H21`; `C76` to `C79`, from pull request
[#1](https://github.com/duncan0k/pubkey-exposure-classification/pull/1); `C80` to `C182`; and
`E-mr-128`, `E-mr-129`, `E-tr-128`, `E-tr-129`, `E-mr-51`, `E-mr-50`, `E-af` to `E-az`,
`E-no-witness`, `E-coinbase-output`, `E-control-block-key`, `E-wrapped-program`,
`E-script-hash-push` and `E-lone-pushdata`. The BIP prints 27 vectors instead of 24: script entry 12
(`S11`) and history rows 14 (`H06`) and 15 (`H21`) are new.

`C137` to `C182`, `E-ak` to `E-az` and the six vectors named after `E-az` above were added after
mutation runs on this implementation and on independent ones: each of them catches at least one
single-rule change that passed all the vectors before it. No vector has a leaf script of 65,536
bytes or more, so the five-byte form of `CompactSize` is not exercised.

## License

BSD-2-Clause OR CC0-1.0, at your option. The test vectors are additionally placed under CC0-1.0.
