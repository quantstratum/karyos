### Added

- Envelope domain 7, REGISTER proof, for both protected classes (ADR-0130 decision 2, karyos#649). Authenticated: the `reg` HKDF context under the registrant's pairwise key, scoped by `stream_id`. Encrypted: the `reg` AEAD context keyed by the receiver block and `stream_id`, plus the `preg` pairwise trailer. Independent vectors cover both: `wire-auth-v1.txt` and `enc_vectors3.py`. No channel uses the domain yet.
