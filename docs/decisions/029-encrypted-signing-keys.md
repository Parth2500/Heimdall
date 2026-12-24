# DR-029: The signing keys are encrypted in the database

- Date: 2026-12-24
- Status: Accepted. The owner chose this option on 2026-12-24.
- Affects: D97 and trust boundary B4 in the [threat model](../threat-model.md), and `signing_keys` in the [schema design](../schema-design.md).

## Before

The plan was Key Vault or KMS for production. The database held only a reference to a private key.

## After

`EncryptedKeyStore` encrypts each private key with AES-256-GCM under a master key. The result is in `signing_keys.private_key_ref`. The master key is in a file on the server, never in the database. `IKeyMaterialStore` stays, so Key Vault or KMS can still replace this store.

## Reason

The deployment is one server of the owner (DR-028). This store needs no cloud account, and token issuance does not depend on an outside service.

## Consequences

- A copy of the database or a backup does not reveal a signing key.
- A person who controls the server can read the master key and copy every signing key. A non-exportable key in Key Vault or KMS prevents the copy. This risk is accepted.
- The operator must keep the master key, and must keep it apart from the backups.
- A signing key is in the memory of the server while it signs.
