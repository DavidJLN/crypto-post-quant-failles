---
title: "TESLA Authentication for Broadcast Remote ID in a DRIP Frame"
abbrev: "DRIP TESLA Frame"
docname: draft-drip-tesla-frame-00
category: exp
submissiontype: IETF
ipr: trust200902
area: Internet
keyword:
 - DRIP
 - Remote ID
 - TESLA
 - post-quantum
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
 -
    fullname: TBD
    organization: TBD
    email: TBD

normative:
  RFC2104:
  RFC2119:
  RFC4082:
  RFC6234:
  RFC8032:
  RFC8174:
  RFC9374:
  RFC9575:
  F3411:
    title: "Standard Specification for Remote ID and Tracking"
    author:
      org: ASTM International
    date: 2022
    seriesinfo:
      ASTM: F3411-22a
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "204"
  SP800-185:
    title: "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash"
    author:
      org: National Institute of Standards and Technology
    date: 2016-12
    seriesinfo:
      NIST: SP 800-185

informative:
  RFC9153:
  RFC9434:
  SHOR:
    title: "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer"
    author:
      name: Peter W. Shor
    date: 1997
    seriesinfo:
      SIAM: "Journal on Computing 26(5)"

--- abstract

The DRIP Authentication Formats (RFC 9575) protect Broadcast Remote ID
with Ed25519 or ECDSA signatures. These signatures will not resist a
cryptographically relevant quantum computer. Their 2 to 5 minute
validity window also lets an attacker replay a signed position while it
is still valid. No standardized post-quantum signature fits in a DRIP
message.

This document defines an experimental DRIP Frame Type that carries a
TESLA (RFC 4082) authentication block next to the UA signature that
every DRIP Frame requires. Observers that implement this document check
a symmetric, per-interval tag. The TESLA key chain is anchored by a
single ML-DSA-44 signature, obtained outside the broadcast. These
observers then refuse forgeries made with a broken UA signature key,
and refuse any message replayed more than a few seconds after it was
sent. Observers that only implement RFC 9575 still verify the UA
signature as usual.

--- middle

# Introduction

Broadcast Remote ID {{F3411}} lets an Unmanned Aircraft (UA) announce
its identity and position to nearby Observers. The DRIP Authentication
Formats {{RFC9575}} add authenticity: each Wrapper, Manifest or Frame
carries a UA signature made with the private key associated with the
UA's DRIP Entity Tag (DET) {{RFC9374}}. Broadcast Endorsements (Links)
chain that key up to a registry.

Two properties of that design motivate this document.

Quantum resistance:
: The DET signature algorithms (Ed25519, ECDSA) are broken by Shor's
  algorithm {{SHOR}}. Replacing them with a post-quantum signature
  inside the existing formats is not possible. The UA Signature field
  is 64 octets, and a whole SAM payload is limited to 201 octets
  ({{Section 3.2.4.2 of RFC9575}}). ML-DSA-44 {{FIPS204}} signatures are
  2420 octets. The smallest candidate signatures that would fit are
  not standardized, or come with public keys of tens of kilobytes that
  no Link can carry ({{sizes}}).

Replay:
: A signed message is valid from its VNB to its VNA timestamp, about 2
  minutes and up to 3 to 5 minutes ({{Section 9.3 of RFC9575}}). A
  message replayed inside that window passes verification;
  {{Section 9.1 of RFC9575}} leaves its detection to non-cryptographic
  checks by the Observer.

TESLA {{RFC4082}} authenticates a broadcast stream with symmetric
primitives only. The UA attaches to each interval's messages a MAC
under a key that it discloses d intervals later. Keys form a one-way
hash chain, so a disclosed key can be checked against an earlier one.
Only the end of the chain, K_0, needs an asymmetric signature. Here it
is one ML-DSA-44 signature per flight. TESLA rejects any message that
arrives after its key may have been disclosed. A replay that is older
than d intervals therefore fails cryptographically.

{{RFC9575}} offers the Frame (SAM Type 0x04, {{Section 4.5 of RFC9575}})
for future formats. A Frame is not a free container: it uses the
UA-Signed Evidence Structure, and Observers MUST check its UA signature.
The format defined here is therefore *hybrid*. Each Frame carries both
the UA signature and a TESLA block:

* an Observer that only implements {{RFC9575}} verifies the UA
  signature, as for any Frame;
* an Observer that knows this Frame Type also checks a digest of the
  Basic ID and Location messages that the UA signature covers. It gets
  the same classical authentication as with an Extended Wrapper;
* an Observer that has the TESLA anchor additionally verifies the TESLA
  tag. That check stays sound against a quantum adversary and rejects
  replays older than d intervals.

The anchor (2477 octets) is too large for efficient broadcast. This
document expects Observers to obtain it outside the broadcast, for
example from the registry that holds the DET ({{anchor}}).

This document is Experimental and uses a Frame Type from the
Experimental range. Its purpose is to let implementers gain experience
with TESLA in Remote ID, together with the measurements in
{{measurements}}.

## Requirements Language

{::boilerplate bcp14-tagged}

## Terminology

This document uses the terms of {{RFC9575}}, {{RFC9434}} and
{{F3411}}. In addition:

Interval:
: A time slot of duration T, numbered from 1, starting at T_0 + i * T
  for interval i.

Key chain:
: The TESLA keys K_0 ... K_N, where K_(j-1) = F(K_j) ({{chain}}).

Disclosure delay (d):
: The number of intervals after which the key of an interval is
  disclosed. The block of interval i discloses K_(i-d).

Anchor:
: The flight parameters, including K_0, signed with ML-DSA-44
  ({{anchor-format}}).

Covered Messages:
: The non-Authentication messages of the Message Pack that carries the
  Frame ({{covered}}).

TESLA-aware Observer:
: An Observer that holds a verified anchor for the UA.

# Overview

~~~ ascii-art
 UA, once per flight                     Registry (e.g. DIME)
 ------------------------------------    ---------------------------
 ML-DSA-44 signs (id, K_0, T_0, T, N, d) ---> anchor, keyed by DET
                                                     |
 UA, every interval i                                | fetched once
 ------------------------------------                v
 Message Pack:                           TESLA-aware Observer
   Basic ID (DET)  -+                      1. UA signature (Ed25519)
   Location        -+- Covered Messages    2. digest of Covered Msgs
   Authentication: DRIP Frame, 6 pages     3. TESLA safety condition
     VNB | VNA | 0xF0 | TESLA block |      4. disclosed key K_(i-d)
     digest | DET | UA signature           5. tag of interval i-d
~~~

Steps 1 and 2 give classical authentication, like an Extended Wrapper.
Steps 3 to 5 give authentication that relies only on the anchor's
ML-DSA-44 signature and on hash functions.

# TESLA Construction

## Key Chain {#chain}

The UA picks K_N at random (16 octets) and computes the chain
backwards. Following {{Section 3.4 of RFC4082}}, the MAC key of an
interval is derived from its chain key with a second function:

~~~
F(k)  = first 16 octets of HMAC-SHA-256(key = k, data = 0x00)
F'(k) = first 16 octets of HMAC-SHA-256(key = k, data = 0x01)

K_(j-1) = F(K_j)          for j = N .. 1
K'_j    = F'(K_j)         MAC key of interval j
~~~

HMAC is defined in {{RFC2104}} and SHA-256 in {{RFC6234}}.

## Tag

The tag of interval i covers the interval number and the Covered
Messages M ({{covered}}):

~~~
tag_i = first 10 octets of HMAC-SHA-256(key = K'_i, data = i || M)
~~~

where i is encoded on 4 octets, big-endian. A tag is 80 bits: a forger
must guess it before K_i is disclosed, with one online attempt per
message.

## Anchor {#anchor-format}

The anchor is 57 octets of parameters followed by their ML-DSA-44
signature (2420 octets), 2477 octets in all:

~~~
octet  0        version (1)
octets 1..20    UAS ID: the 20-octet UAS ID field of the Basic ID
                Message (for a DET used as a Specific Session ID:
                0x01, the 16-octet DET, then 3 zero octets)
octets 21..36   K_0
octets 37..44   T_0, milliseconds since 1970-01-01T00:00:00Z, big-endian
octets 45..48   T, interval duration in milliseconds, big-endian
octets 49..52   N, chain length, big-endian
octets 53..56   d, disclosure delay in intervals (at least 2), big-endian
~~~

The UAS ID field MUST be byte-for-byte the UAS ID field of the Basic ID
Messages that the UA broadcasts during the flight. The signature is an
ML-DSA-44 signature {{FIPS204}} over the 57 octets, with the context
string "tesla-rid ancrage v1" (20 ASCII octets). The UA MAY use the
hedged or the deterministic variant.

The ML-DSA-44 public key that verifies the anchor MUST be bound to the
UA's DET by the registry ({{anchor}}).

# The TESLA Frame

## Frame Type

This document uses Frame Type 0xF0, the first value of the
Experimental range ({{Section 8.1 of RFC9575}}). See {{iana}}.

## Frame Evidence Data

~~~ ascii-art
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+---------------+---------------+---------------+
|  Frame Type   |    Version    |                               |
|     0xF0      |      0x01     |    Interval Number i (4 o)    |
+---------------+---------------+               +---------------+
|                               |                               |
+---------------+---------------+                               +
|                                                               |
+                         Tag (10 octets)                       +
|                                                               |
+---------------+---------------+---------------+---------------+
|                                                               |
+                                                               +
|                                                               |
+                 Disclosed Key K_(i-d) (16 octets)             +
|                                                               |
+                                                               +
|                                                               |
+---------------+---------------+---------------+---------------+
|                                                               |
+               Covered Messages Digest (8 octets)              +
|                                                               |
+---------------+---------------+---------------+---------------+
~~~
{: title="TESLA Frame Evidence"}

Version:
: 0x01. Observers MUST reject other values.

Interval Number:
: i, the interval in which the Covered Messages are sent, from 1 to
  N + d. In intervals N + 1 to N + d, the block only discloses keys: the
  Tag is zero and is not checked.

Tag:
: tag_i over the Covered Messages.

Disclosed Key:
: K_(i-d). While i <= d, nothing is disclosed yet, and the UA repeats
  K_0.

Covered Messages Digest:
: The hash of {{Section 4.4.3 of RFC9575}}, applied to the Covered
  Messages, for the hash algorithm of the UA's DET. For a DET using
  cSHAKE128 {{SP800-185}}:
  cSHAKE128(Covered Messages, 64, "", "Remote ID Auth Hash").

The Frame Evidence Data is therefore 39 octets. With the SAM Type, VNB,
VNA, Frame Type, DET and UA Signature of {{Section 4.1 of RFC9575}}, the
SAM Authentication Data is 129 octets, carried in 6 Authentication
Message pages (17 + 5 * 23 = 132 octets of capacity).

Note on byte order: VNB and VNA are little-endian, as in {{RFC9575}}.
The TESLA fields are big-endian, as in the anchor.

## Covered Messages {#covered}

The Covered Messages are the messages of the Message Pack that carries
the Frame, except Authentication Messages. They are sorted by Message
Type in ascending order (stable for equal types) and concatenated,
25 octets each, including their Message Type and Protocol Version
octet. This is the order used by the Extended Wrapper. A Message Pack
carrying a TESLA Frame has room for at most 3 Covered Messages. It
SHOULD carry the Basic ID Message with the UA's DET and the Location
Message.

The Covered Messages are only defined for the Extended Transports
(Wi-Fi Beacon and NAN, Bluetooth 5 Long Range), where a Message Pack
carries the Frame and the messages it covers together.

# UA Procedure

Before the flight, the UA:

1. picks K_N, computes the chain, and signs the anchor;
2. publishes the anchor and its ML-DSA-44 public key through the
   registry ({{anchor}}).

For each interval i, at least once:

1. build the Covered Messages M (Basic ID, Location);
2. compute tag_i over M, and take K_(i-d);
3. compute the Covered Messages Digest of M;
4. sign the Frame as specified in {{Section 4.1 of RFC9575}}, with VNB
   and VNA chosen as recommended there;
5. broadcast M and the 6 Authentication pages in one Message Pack.

The UA SHOULD keep sending blocks for d intervals after the last
authenticated one, so that the last keys are disclosed.

# Observer Procedure

On receiving a Message Pack with a DRIP Frame of Frame Type 0xF0:

1. Reassemble the Authentication pages. Verify the Frame as required
   by {{Section 4.5 of RFC9575}} (UA signature, VNB/VNA).
2. Check that the Frame Evidence Data is 39 octets and the Version is
   1. Recompute the digest of the Covered Messages of this pack and
   compare it with the Covered Messages Digest. On success, the Covered
   Messages are authenticated **classically**: this is as strong as the
   UA signature.

An Observer that holds a verified anchor for this UA also performs the
TESLA checks of {{RFC4082}}:

3. **Identity**: the Basic ID in the Covered Messages MUST carry the
   anchor's UAS ID.
4. **Safety condition**: let x be the latest interval the UA can be in,
   according to the Observer's clock plus its maximum clock offset
   from the UA. If x >= i + d, K_i may already be public: the Observer
   MUST discard the TESLA block (as "too late"). If i > x, the block is
   premature and MUST be discarded.
5. **Disclosed key**: if i - d is greater than the index v of the latest
   key known, check that F applied (i - d - v) times to K_(i-d) gives
   K_v. If not, discard the key.
6. **Tag**: keep (i, tag_i, M) until K_i is known. Then check tag_i with
   K'_i = F'(K_i). Only then are the Covered Messages authenticated
   **by TESLA**.

An Observer SHOULD do steps 3 and 4, which are cheap, before the UA
signature verification of step 1. This keeps a flood of stale or
premature Frames from costing a signature verification each.

The Observer SHOULD report the two levels separately: classical
authentication after step 2, and TESLA authentication after step 6,
d intervals later.

# Anchor Distribution {#anchor}

The anchor is specific to each flight, and too large to broadcast
efficiently. On a test bench (see {{measurements}}), broadcasting it in
18 fragments took about 6 s at 4 frames per second, and opened a
denial-of-service attack on the Observer's reassembly buffer.

This document therefore expects the UA, or its operator, to deposit
the anchor with a registry before or at take-off, indexed by the DET.
TESLA-aware Observers fetch it when they have connectivity, before or
during the observation. The DRIP architecture {{RFC9434}} already
provides registries reachable through DNS. The exact retrieval protocol
is out of scope of this document.

The registry does not need to be trusted for authenticity: the anchor
is self-authenticating under the UA's ML-DSA-44 key. A malicious
registry can withhold an anchor, which makes the Observer fall back to
classical authentication, but it cannot forge one. The binding between
the ML-DSA-44 public key and the DET MUST itself resist quantum
adversaries, for instance as a post-quantum endorsement published by
the registry. A DRIP Link cannot carry it: the Link holds a 32-octet
key and a 64-octet signature.

An Observer without connectivity gets classical authentication only.

# Security Considerations

Quantum adversary:
: An adversary able to recover the UA's Ed25519 private key can forge
  Frames that pass steps 1 and 2. It cannot compute tag_i before K_i is
  disclosed: K_i is derived from K_N by HMAC-SHA-256 only, and
  guessing an 80-bit tag online gives no foothold to Grover's
  algorithm. A TESLA-aware Observer therefore rejects the forgery at
  step 6. The only asymmetric primitive it relies on is ML-DSA-44, once
  per flight.

Replay:
: A replayed Frame passes steps 1 and 2 within its VNB/VNA window. It
  fails step 4 as soon as it is d intervals old (2 s with the
  parameters of {{timing}}). A relay faster than d intervals is not
  detected by either layer; this is inherent to Broadcast RID.

Clock:
: TESLA requires the Observer to know an upper bound of its clock
  offset from the UA, smaller than d * T minus the transmission delay.
  An Observer whose clock is wrong may accept forged messages. Observers
  SHOULD raise an alarm when a block arrives that is premature but
  carries a valid key, since that indicates a clock error.

Denial of service:
: Each Frame costs the Observer a signature verification, as with any
  DRIP format. The TESLA layer adds a buffer of messages waiting for
  their key. Observers MUST bound it, and SHOULD keep one buffer per UA.

Covered Messages:
: Only the Covered Messages are authenticated. Messages sent outside a
  Message Pack carrying a TESLA Frame are not.

Privacy:
: The anchor reveals the flight's start time and duration to whoever
  can query the registry.

# IANA Considerations {#iana}

This document requests no IANA action. It uses Frame Type 0xF0 from
the Experimental range of the "DRIP Frame Types" registry
({{Section 8.1 of RFC9575}}).

Should this experiment lead to a standard, a Frame Type would be
requested in the Expert Review range (0x01 to 0x9F).

# Timing Considerations {#timing}

With T = 1 s and d = 2 (the values used in {{measurements}}), a
TESLA-aware Observer that already has the anchor authenticates a
position about 2 to 3 s after it is sent. It must wait for the next
block, then for the disclosure of its key. Shorter intervals reduce
this delay, at the cost of more blocks per second.

--- back

# Test Vectors

These vectors were produced by the implementation described in
{{implementation}}. That implementation's test suite reads them back
from this document.

Inputs:

* UA Ed25519 private key {{RFC8032}} (seed), and its public key:

~~~ test-vector ed25519-private
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
~~~

~~~ test-vector ed25519-public
d0 4a b2 32 74 2b b4 ab 3a 13 68 bd 46 15 e4 e6
d0 22 4a b7 1a 01 6b af 85 20 a3 32 c9 77 87 37
~~~

* DET (an arbitrary 16-octet value here, not computed as in
  {{RFC9374}}):

~~~ test-vector det
44 45 54 2d 54 45 53 4c 41 2d 46 52 41 4d 45 31
~~~

* TESLA: K_N = 16 octets of 0x09, N = 30, d = 2, T = 1000 ms,
  T_0 = 1796724000000 ms (2026-12-08T10:00:00Z). The vector is for
  interval i = 5. K_0, K_5 and K'_5:

~~~ test-vector tesla-k0
18 27 5c 7e 50 5f 59 e6 16 0a 90 4f 76 5c b8 04
~~~

~~~ test-vector tesla-ki
34 7c 2d e2 f1 e9 6f e6 52 db f8 ed f8 b2 83 18
~~~

~~~ test-vector tesla-kmac
1a 27 da 51 5c a0 f3 37 ce 64 96 14 e2 7a 64 4b
~~~

* VNB = 250423205 and VNA = 250423325 (seconds since
  2019-01-01T00:00:00Z, that is T_0 + 5 s, valid 120 s). The page
  timestamp is equal to VNB.

* Covered Messages: a Basic ID Message (UA Type 2, ID Type 4, UAS ID
  0x01 followed by the DET), then a Location Message (status 2,
  latitude 48.8566000, longitude 2.3522000, other fields zero):

~~~ test-vector covered
02 42 01 44 45 54 2d 54 45 53 4c 41 2d 46 52 41
4d 45 31 00 00 00 00 00 00 12 20 00 00 00 f0 ec
1e 1d d0 ea 66 01 00 00 00 00 00 00 00 00 00 00
00 00
~~~

Outputs:

* Covered Messages Digest (cSHAKE128):

~~~ test-vector digest
5b e8 e1 a4 76 73 85 9b
~~~

* TESLA block (Version, Interval Number, tag_5, K_3):

~~~ test-vector block
01 00 00 00 05 9e 46 92 c5 c8 0c 37 0a e3 13 10
4f 0c 77 cc 56 81 ae 9d 7c a8 ec 90 34 72 c5
~~~

* The 6 Authentication Messages (25 octets each), as broadcast after
  the Covered Messages in the Message Pack:

~~~ test-vector pages
22 50 05 81 a5 27 ed 0e 04 a5 27 ed 0e 1d 28 ed
0e f0 01 00 00 00 05 9e 46 22 51 92 c5 c8 0c 37
0a e3 13 10 4f 0c 77 cc 56 81 ae 9d 7c a8 ec 90
34 72 22 52 c5 5b e8 e1 a4 76 73 85 9b 44 45 54
2d 54 45 53 4c 41 2d 46 52 41 4d 22 53 45 31 23
ac 58 f5 f9 db 12 58 51 1c b0 46 8f ed aa 69 61
d6 a8 01 e7 22 54 52 ea b0 6f c3 df a7 24 cb 86
5e 0e df f2 cd 93 e0 c6 e3 36 ca 3b b1 22 55 dd
14 3e 73 cc 0b ac db 1d 3c 2e 06 f2 44 96 4c a5
aa 8a 02 00 00 00
~~~

# Measurements {#measurements}

This appendix is informative. All values come from a virtual test bench
(mac80211_hwsim Wi-Fi radios in a Linux virtual machine, Wi-Fi Beacon
transport), comparing three schemes with one authenticated position
per second. The DRIP side implements Links and Extended Wrappers with
Ed25519 and was checked against the examples of {{RFC9575}}.

| Scheme | Octets per beacon | First authenticated position | Replay after 3 s / 60 s |
|---|---|---|---|
| DRIP Extended Wrapper | 234 | 1.0 s (Link received first) | accepted / accepted |
| TESLA, private Authentication Type, anchor from a registry | 159 | 2.5 to 2.7 s | rejected / rejected |
| This document (computed from the format, not measured) | 259 | classical: as DRIP; TESLA: about 2.5 s | classical: accepted; TESLA: rejected |
{: #sizes title="Comparison (bench measurements, 5 trials)"}

Verifying one position cost the Observer 33 to 36 us with Ed25519,
and 0.53 to 0.61 us for TESLA. These figures were measured on a desktop
processor, not on an embedded Observer.

Post-quantum signatures considered for a DRIP Wrapper, whose signature
cannot exceed 176 octets even if the field were made variable:

| Signature | Status | Signature size | Public key size |
|---|---|---|---|
| ML-DSA-44 | FIPS 204 | 2420 | 1312 |
| FN-DSA (Falcon-512) | being standardized | 666 | 897 |
| SLH-DSA-128s | FIPS 205 | 7856 | 32 |
| MAYO-2 | NIST additional signatures, round 3 | 186 | 4912 |
| SQIsign (level I) | NIST additional signatures, round 3 | about 200 (148 in round 2) | 65 to 83 |
| UOV (level I) | NIST additional signatures, round 3 | 96 to 128 | 43 000 to 272 000 |

Sizes are in octets. The candidate figures are taken from secondary
sources and should be checked against the submission packages.

# Implementation {#implementation}

The construction is implemented in Rust (no_std) as part of a personal
research project. It includes the DRIP Frame, the TESLA block,
cSHAKE128 checked against the {{SP800-185}} examples, and the vectors
above. The project is not published as of this version of the
document.

# Acknowledgments
{:numbered="false"}

TBD.
