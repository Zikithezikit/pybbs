# API reference

pybbs has two layers. The functions work on `bytes` and are named after the
operations of the draft. The typed layer wraps keys in `SecretKey` and
`PublicKey`, which carry their ciphersuite so that it cannot be mixed up.
Both layers give the same results, and signatures and proofs are `bytes` in
both.

```python
import pybbs
from pybbs import Ciphersuite, PublicKey, SecretKey
```

## Ciphersuites

```python
class Ciphersuite(enum.Enum):
    BLS12_381_SHA_256 = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_"
    BLS12_381_SHAKE_256 = "BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_"
```

The value is the ciphersuite identifier of the draft (section 7.2). Every
function on bytes except `sk_to_pk` takes the ciphersuite as a required
keyword argument, and the key types carry it. A key, signature or proof
made with one ciphersuite does not verify with the other.

## Functions on bytes

### keygen

```python
pybbs.keygen(
    key_material: bytes | bytearray,
    *,
    key_info: bytes = b"",
    key_dst: bytes | None = None,
    ciphersuite: Ciphersuite,
) -> bytes
```

KeyGen (section 3.4.1). Derives a 32-byte secret key from `key_material`,
which must be 32 to 65,535 bytes that are random and infeasible to guess.
`key_info`, at most 65,535 bytes, derives separate keys from the same
material. `key_dst` is the domain separation tag, 1 to 255 bytes. `None`
selects the default of the ciphersuite, `ciphersuite_id || "KEYGEN_DST_"`.
The same inputs always give the same key.

### generate_secret_key

```python
pybbs.generate_secret_key(*, ciphersuite: Ciphersuite) -> bytes
```

KeyGen on 32 fresh random bytes from the operating system, drawn and used
inside the native module. Returns the 32-byte secret key.

### sk_to_pk

```python
pybbs.sk_to_pk(secret_key: bytes | bytearray) -> bytes
```

SkToPk (section 3.4.2). Returns the 96-byte public key. The secret key must
be 32 bytes that encode an integer from 1 to r - 1. The result does not
depend on the ciphersuite, so there is no ciphersuite argument.

### sign

```python
pybbs.sign(
    secret_key: bytes | bytearray,
    public_key: bytes,
    messages: Sequence[bytes],
    *,
    header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bytes
```

Sign (section 3.5.1). Returns the 80-byte signature. `public_key` must be
the public key of `secret_key`; pybbs recomputes it and raises
`KeyMismatchError` otherwise. `messages` is a list, tuple or other sequence
of `bytes`, and may be empty. The header is signed too, and every proof
reveals it. The same inputs always give the same signature.

### verify

```python
pybbs.verify(
    public_key: bytes,
    signature: bytes,
    messages: Sequence[bytes],
    *,
    header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bool
```

Verify (section 3.5.2). Returns `True` if the signature is valid for the
messages, the header and the key, and `False` in every other case.

### proof_gen

```python
pybbs.proof_gen(
    public_key: bytes,
    signature: bytes,
    messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bytes
```

ProofGen (section 3.5.3). Proves knowledge of a signature over `messages`
and `header` while revealing only the messages at `disclosed_indexes`.
Indexes count from 0 and must be strictly ascending. The proof also covers
`presentation_header`, which the holder chooses, for example a nonce from
the verifier.

The signature is verified first, and `InvalidSignatureError` is raised if it
does not verify. Each call draws fresh random scalars from the operating
system, so two proofs of the same signature differ and cannot be linked to
each other. Returns the proof: 272 bytes plus 32 for each undisclosed
message.

### proof_verify

```python
pybbs.proof_verify(
    public_key: bytes,
    proof: bytes,
    disclosed_messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
    ciphersuite: Ciphersuite,
) -> bool
```

ProofVerify (section 3.5.4). `disclosed_messages` are the revealed
messages, in the order of `disclosed_indexes`. Returns `True` if the proof
is valid and `False` in every other case.

## Typed layer

### SecretKey

```python
SecretKey(secret_key: bytes | bytearray, *, ciphersuite: Ciphersuite)
SecretKey.generate(*, ciphersuite: Ciphersuite) -> SecretKey
SecretKey.from_key_material(
    key_material: bytes | bytearray,
    *,
    key_info: bytes = b"",
    key_dst: bytes | None = None,
    ciphersuite: Ciphersuite,
) -> SecretKey

key.ciphersuite -> Ciphersuite
key.public_key() -> PublicKey
key.sign(messages: Sequence[bytes], *, header: bytes = b"") -> bytes
key.to_bytes() -> bytes
```

The constructor checks the key the way `sk_to_pk` does. `generate` and
`from_key_material` are `generate_secret_key` and `keygen` with the result
wrapped.

A `SecretKey`:

- has a repr that names the ciphersuite and leaves the key out;
- refuses to be pickled, since that would copy the key into a byte stream;
- compares equal to another `SecretKey` with the same key and ciphersuite,
  using `hmac.compare_digest`, so the time does not depend on the keys;
- is immutable and not hashable;
- copies the key it is given into a `bytearray` and zeroes that copy when
  it is freed.

The last point only shortens the life of one copy. See
[Secrets in memory](#secrets-in-memory).

### PublicKey

```python
PublicKey(public_key: bytes, *, ciphersuite: Ciphersuite)

key.ciphersuite -> Ciphersuite
key.verify(signature: bytes, messages: Sequence[bytes], *, header: bytes = b"") -> bool
key.proof_gen(
    signature: bytes,
    messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
) -> bytes
key.proof_verify(
    proof: bytes,
    disclosed_messages: Sequence[bytes],
    disclosed_indexes: Sequence[int],
    *,
    header: bytes = b"",
    presentation_header: bytes = b"",
) -> bool
key.to_bytes() -> bytes
```

The constructor checks that the bytes are the canonical encoding of a point
of G2 other than the identity, and raises `InvalidInputError` otherwise.
`proof_gen` is on the public key because the holder, not the signer, makes
proofs. A `PublicKey` is immutable, hashable, comparable and can be
pickled. Its repr is an expression that rebuilds it.

## Types of arguments

- Public inputs (public keys, signatures, proofs, headers, presentation
  headers) are `bytes` and nothing else. A `bytearray`, `memoryview` or
  `str` raises `TypeError`.
- Secret inputs (`secret_key`, `key_material`) may also be a `bytearray`,
  which the caller can wipe after the call.
- `messages` and `disclosed_messages` are a sequence of `bytes`, such as a
  list or a tuple. `bytes`, `bytearray` and `str` themselves are refused,
  since iterating over them would give single bytes or characters.
- `disclosed_indexes` is a sequence of `int`. `bool` is refused even though
  it is a subclass of `int`.

## Errors

| Situation | Outcome |
|---|---|
| An argument of the wrong type | `TypeError` |
| `verify`, `proof_verify`: anything the draft calls INVALID, including a malformed key, signature or proof, bad indexes and inputs over a limit | `False` |
| `keygen`, `sk_to_pk`, `sign`, `proof_gen`, the key constructors: a bad length, value or index, or an input over a limit | `InvalidInputError` |
| `sign`: the public key does not belong to the secret key | `KeyMismatchError` |
| `proof_gen`: the signature does not verify | `InvalidSignatureError` |
| The operating system cannot provide random bytes | `RandomnessError` |
| A check that should never fail | `InternalError` |
| The known-answer self-test fails when the package is imported | `SelfTestError` |

Every exception pybbs raises itself derives from `BbsError`.
`InvalidInputError` also derives from `ValueError`, `KeyMismatchError` from
`InvalidInputError`, and `SelfTestError` from `ImportError`, so a failed
self-test makes `import pybbs` fail.

The verify functions return `False` instead of raising because their inputs
come from the other party. A caller only needs to handle one outcome for
"not valid". No message, log line or repr contains key material, messages
or scalars.

## Limits

| Input | Limit |
|---|---|
| Number of messages | 65,535 |
| One message | 16 MiB |
| All messages of one call together | 256 MiB |
| Header | 16 MiB |
| Presentation header | 16 MiB |
| Key material | 32 to 65,535 bytes |
| Key info | 65,535 bytes |
| Key DST | 1 to 255 bytes |
| Proof | 272 + 32 * 65,535 bytes |

Apart from the key material and key info limits of KeyGen, the draft bounds
these inputs only through its 8-byte length prefixes. pybbs adds the limits
above so that the memory and time of one call stay bounded. `proof_verify`
reads the number of messages a proof implies from its length and checks it
against the limit before doing anything else.

## Threads

The native functions release the GIL while they work, so calls from several
threads run in parallel. On the free-threaded build of CPython pybbs runs
without the GIL. The generators of each ciphersuite are computed once and
cached for the life of the process.

## Secrets in memory

The native code wipes every buffer that held secret data before it frees
it. Python objects are different: `bytes` cannot be wiped, and Python may
copy or move them. That includes the secret key bytes a caller passes in or
gets back from `to_bytes()`, and the undisclosed messages passed to
`proof_gen`. A caller who wants to limit copies can pass secret keys and
key material as a `bytearray` and zero it afterwards.
