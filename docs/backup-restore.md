# Back up and restore Heimdall

This guide is for the operator of the [Docker Compose deployment](deploy-cloudflare.md). The scripts are in [`deploy/`](../deploy). The security decisions are D102 and D103 in the [threat model](threat-model.md#backup-and-restore-issue-187). "Other platforms" at the end covers a deployment without the scripts.

## What to back up

| Data | Where it is | How to keep it |
|---|---|---|
| Tenants, clients, users, passkeys, consents, the audit log | Database | `backup.sh` |
| The private signing keys, encrypted | Database (`signing_keys`) | `backup.sh` |
| The Data Protection keys, encrypted | Database (`data_protection_keys`) | `backup.sh` |
| `secrets/master.key`, which opens the signing keys | File | Password manager |
| `secrets/key-ring.pfx`, which opens the Data Protection keys | File | Password manager |
| `.env` and `heimdall.env`: passwords, the tunnel token, the key for sign-up codes | File | Password manager |
| The backup identity: the private key that opens a backup file | Not on the server | Password manager |

Never store a file from `secrets/` next to a backup. A backup file alone does not give the signing keys (D103).

If you lose a file:

| Lost file | Result |
|---|---|
| `secrets/master.key` | Heimdall cannot sign with the keys in the backup. See [Lost or stolen master key](operations.md#lost-or-stolen-master-key). |
| `secrets/key-ring.pfx` | No lasting loss. See [Lost or stolen certificate](operations.md#lost-or-stolen-certificate). |
| The backup identity | Nobody can open the old backups. Create a new identity and make a new backup at once. |

## Set up

You need [`age`](https://github.com/FiloSottile/age), a free program that encrypts files. On the server: `sudo dnf install age` (Fedora) or `sudo apt install age` (Debian, Ubuntu).

1. On **another** computer, create the backup identity:
   ```
   age-keygen -o heimdall-backup-identity.txt
   ```
2. Put the contents of the file in your password manager. Then delete the file.
3. The command also printed a public key that starts with `age1`. On the server, in `Heimdall/deploy`:
   ```
   echo 'age1...' > secrets/backup-recipients.txt
   ```

The server can now write backups but cannot read them.

## Back up

```
./backup.sh
```

The script writes one encrypted file to `deploy/backups/` and prints its name. The server keeps running. Give a folder as an argument to write to another place.

**Copy each file to another machine or an external disk.** A backup on the same disk does not help when the disk fails.

Run it each day with a systemd timer. After a computer was off or suspended, the timer runs the missed backup. As a user that may use Docker, create two files in `~/.config/systemd/user/`. Change the path to your folder.

`heimdall-backup.service` also deletes files after 30 days:

```
[Service]
Type=oneshot
WorkingDirectory=%h/Heimdall/deploy
ExecStart=%h/Heimdall/deploy/backup.sh
ExecStart=find backups -name heimdall-*.dump.age -mtime +30 -delete
```

With rootless Podman, add this line to `[Service]`, because the timer does not read the settings of your shell:

```
Environment=DOCKER_HOST=unix://%t/podman/podman.sock
```

`heimdall-backup.timer`:

```
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Then start the timer, and run one backup now to check it:

```
systemctl --user daemon-reload
systemctl --user enable --now heimdall-backup.timer
systemctl --user start heimdall-backup.service && ls backups
```

The timer runs only while you are signed in. For a server where nobody signs in, run `loginctl enable-linger` once.

- You lose every change after the last backup. With a daily backup, that is up to one day.
- A backup keeps the data of a person after you delete it from the database. Do not keep backups longer than you need them.
- Test a restore after you set this up, and then a few times each year.

## Restore

The new version of Heimdall must be the version of the backup or a later one.

1. On a new server, follow [the deployment guide](deploy-cloudflare.md) up to step 2, but do not run `init.sh`. Put `.env`, `heimdall.env`, and `secrets/` back from the password manager. Then start only the database:
   ```
   docker compose up -d --wait postgres
   ```
   On the existing server, stop Heimdall:
   ```
   docker compose stop heimdall
   ```
2. If the backup is less than 10 minutes old, wait until it is older. Heimdall does not know the client assertions and DPoP proofs that were used after the backup. They have expired by then.
3. Put the backup identity in a file in memory, not on the disk: paste it into `/dev/shm/identity.txt`.
4. Restore, and delete the identity:
   ```
   ./restore.sh backups/heimdall-20261224T031500Z.dump.age /dev/shm/identity.txt
   rm /dev/shm/identity.txt
   ```
   The script restores into a new database, ends all access (see the next section), and then gives the database its real name. If a step fails, the current database stays as it was. If the script warns about a master key, put that key back before you continue.
5. Repeat the security changes that were made after the backup (see "What a restore undoes"). Do this **before** you start the server.
6. Start Heimdall. It first applies the migrations that the backup does not have:
   ```
   docker compose up -d
   ```
7. Check that you can sign in. Then delete the old database, which still holds personal data. The script printed its name:
   ```
   docker compose exec postgres dropdb -U postgres heimdall_before_<time>
   ```

## What a restore does to sessions and tokens

A backup is older than the last sign-out and the last token rotation. Without more work, a restore makes an ended session active again. It also makes a used refresh token valid again, and Heimdall does not see the reuse. Heimdall cannot know which of them were ended after the backup. So `restore.sh` ends all of them (D102):

| Data | After the restore |
|---|---|
| Sessions | All ended. Every user signs in again. |
| Token families and refresh tokens | All revoked, with the reason `admin`. Every app needs a new sign-in. |
| Unused authorization codes, open sign-in requests, passkey challenges | Deleted. |
| Codes for sign-up and password reset | Expired. The user starts again. |
| Emails in the outbox | Deleted. Most of them were sent before. |
| Clients with a back-channel logout URI | Heimdall sends a logout for each active sign-in in the backup. It cannot send one for a sign-in after the backup. |
| Access tokens | They work until they expire, 5 minutes by default, at an API that checks them offline. `/userinfo` and `/introspect` refuse them. |

The audit event `database.restored` records the numbers.

## What a restore undoes

These changes are lost when they were made after the backup. Some of them protected an account or a key, so repeat them.

| Change after the backup | After the restore | What to do before the start |
|---|---|---|
| `remove-key` for a stolen signing key | **The stolen key signs again.** | Run `remove-key` again. |
| `rotate-secret` for a leaked secret | The leaked secret works again. The new one does not. | Run `rotate-secret` again with `--overlap 00:00:00`. Give the new secret to the client. |
| `disable-user` | The user is active again. | Run `disable-user` again. |
| `set-registration` with `closed` | **Sign-up is open again.** | Run `set-registration` again. |
| A password reset | The old password works again. | If the old password was stolen, run `disable-user`. Later, agree on a time with the user, run `enable-user`, and let the user reset the password at once. The old password works in that short time, because a disabled user cannot reset it. |
| A removed passkey | The passkey works again. | Tell the user to remove it again. For a stolen device, run `disable-user` first. |
| A removed app (consent) | The app has its permission again, but no token. | Tell the user to remove it again. |
| New accounts, passkeys, clients, and tenants | They are gone. | Create the tenants, the clients, and the accounts from `create-user` again. Other users sign up again. Each new account has a new `sub`. |

Run a command with the server stopped like this:

```
docker compose run --rm -T heimdall disable-user login.example.com alice@example.com
```

The audit log lists these changes, if the old database still answers. Use the name that the script printed, and the time of the backup from its file name (UTC):

```
docker compose exec -T postgres psql -U postgres -d heimdall_before_<time> -c "
  SELECT occurred_at, type, tenant_id, subject_user_id, client_pk, data FROM audit_events
  WHERE occurred_at >= '2026-12-24 03:15:00+00'
    AND type IN ('key.removed', 'client.secret_rotated', 'client.registered', 'tenant.created', 'tenant.changed',
                 'user.created', 'user.disabled', 'user.enabled', 'password.reset', 'passkey.removed', 'consent.revoked', 'registration.completed')
  ORDER BY occurred_at"
```

If the old database is lost, nothing lists the changes. Then use your own notes, such as the record of an incident.

The audit events after the backup are not in the restored database. If you need them for an investigation, keep the old database or export its `audit_events` before step 7.

## Other platforms

A managed PostgreSQL service has its own backups and can restore to a point in time. The same rules apply:

1. Restore into a new database. Do not start a server on it.
2. Run [`after-restore.sql`](../deploy/postgres/after-restore.sql) in one transaction. The login must see the rows of every tenant, so it must be a superuser or have `BYPASSRLS`. With any other login, row-level security hides the rows, and the script ends nothing. Check that the counts in the `database.restored` event are not zero.
3. Continue with step 5 of "Restore".
