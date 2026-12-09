# OpenDDS Security

This document is intended as a collection of high-level notes on OpenDDS
Security. OpenDDS Security provides security controls and capabilities for
RTPS, which includes authentication of participants and encryption of messages.
It is an implementation of DDS Security Version 1.1 (OMG formal/2018-04-01).

## DDS Security 1.2 Participant Algorithm Information

OpenDDS implements a subset of DDS Security 1.2 (OMG formal/2025-03-06) that
lets participants announce the cryptographic algorithms they support and
require.  It does not claim DDS Security 1.2 conformance.

### Discovery

`DdsSecurityParams.idl` has the `CryptoAlgorithmBit`, `CryptoAlgorithmSet`
and participant algorithm information types (7.3.8 to 7.3.14) and the bits
defined in clause 8.  `DDS::Security::ParticipantBuiltinTopicData` carries
them as `digital_signature` (PID `0x1010`), `key_establishment` (PID
`0x1011`) and `symmetric_cipher` (PID `0x1012`), see 7.5.1.4.

A parameter is written only when its value differs from the default in
7.3.11.2, 7.3.12.2 or 7.3.13.2, and a missing parameter is read as that
default.  The defaults describe a DDS Security 1.1 participant using the
built-in plugins, so in that configuration no new parameter is sent.  The
parameters do not have the must-understand bit, so DDS Security 1.1
implementations ignore them.

The local values are kept by `Spdp` and are also part of `c.pdata` in the
authentication handshake.  `dds/DCPS/SecurityAlgorithms.h` has the defaults
and the helpers used by discovery.

### Compatibility Check

Before authenticating a discovered participant, `Spdp::pre_check_auth`
checks that both participants' `digital_signature`, `key_establishment` and
`symmetric_cipher` information is compatible (9.8.2, 7.3.10.1 to 7.3.13.1).
A participant that fails the check is treated like one that fails
authentication: it is matched as unauthenticated if
`allow_unauthenticated_participants` is set and rejected otherwise (9.8.3).
The check also runs when an authentication request arrives from a
participant that was matched as unauthenticated.

Bits 16 to 30 of a `CryptoAlgorithmSet` are vendor-specific (7.3.8).  When
the other participant has a different RTPS vendor ID they are removed from
the supported masks, so a required vendor-specific algorithm is only accepted
in compatibility mode and through a standard algorithm.  Plugins that need a
vendor-specific algorithm across vendors need a standard bit for it.

## Debug Logging

OpenDDS Security has debug messages like the rest of OpenDDS, many are under
the `DCPSSecurityDebug` but, as of writing, there are sill many messages still
under `DCPSDebugLevel` and `DCPSTransportDebugLevel` and need to be
transitioned. Security debug messages are broken broken down into named
categories which can be specified individually or activated on the same
accumulative 1 to 10 scale as `DCPSDebugLevel`.

See https://opendds.readthedocs.io/en/master/devguide/run_time_configuration.html#security-debug-logging
for the categories and usage, or `dds/DCPS/debug.h` and `dds/DCPS/debug.cpp`
for the source.

## Authentication

Authentication occurs after participants discover each other. It consists of a
three-way handshake using the "builtin SPDP participant" readers and writers.

- Request
  - Based on GUIDs, one side takes the lead and starts the handshake by sending
    their security documents. We can call this participant the leader, with the
    other side being the follower.
- Reply
  - The follower will verify the leader and send their own documents back.
- Final
  - Finally the leader will verify the follower and send a "final" message
    back, signaling that association can continue.

The role taken in the authentication handshake can be overridden using
`OpenDDS::DCPS::security_debug.force_auth_role`.

<!-- TODO: List OMG authentication states and what they actually mean -->

## Key Exchange

During key exchange all keys of secure entities will be exchanged using the
"Builtin Participant Volatile Message Secure" topic. It can be thought of as a
boot strap to the normal security.

- Because they are special keys, "volatile" keys all have the key id `00 00 00 00`.

- Each side should send at least 8 keys, one for each secure entity.

- `bookkeeping` security debug logging category will show when these keys are
  generated and exchanged. `showkeys` security debug logging category will log
  the keys themselves.

## Fake Encryption

Anyone debugging OpenDDS security to any significant extent will probably find
the fake encryption option useful. It disables all encryption in OpenDDS
Security, but leaves the rest of the infrastructure alone. This allows one to
see what is being sent in Wireshark.

To enable it, pass `-DCPSSecurityFakeEncryption=1` to all programs using
security. If all participants are not set the same, it will cause security to
fail. It can also be set in the common section of ini files. Refer to the RTPS
and DDS Security specs for the structure of secure RTPS packets to aid in
manually demarshaling them.
