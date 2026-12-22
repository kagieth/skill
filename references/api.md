# Kagi command recovery

Each command prints one JSON line. Success has `ok: true`. Failure exits with
code 1 and includes `ok: false`, `error` and `hint`. Input errors also give the
`field` to correct. Use the table only as needed.

| Error | Recovery |
| --- | --- |
| `node_unsupported` | Use a patched Node.js release ≥22. The script blocks 26.15.0. |
| `invalid_input` | Correct the named `field`. If none is given, check flags, Safe ID, calls, origin and private file permissions. Reject links in the identity directory. Never inspect key contents. |
| `not_paired` | Run `scopes`. For a missing or revoked grant, ask a current owner to approve a new request. Verify with `read`. |
| `grant_expired` | Request a new grant from a current owner. Verify access and preview again. |
| `owner_changed` | Stop. Verify current owners in Kagi. Have a current owner revoke the old grant and approve a new one. |
| `waiting_approval` | Have the owner review and sign the access grant in Kagi. Resume a connection with `connect-finish <id>` or check a request with `read`. |
| `connection_closed` | Run `scopes` to check whether access succeeded. If needed, start a fresh connection in Kagi. Never reuse a closed ID. |
| `digest_mismatch` | Run a new preview. Show the entire draft and obtain explicit confirmation again. |
| `uncertain_write` | Never retry automatically. Use `read` to match the draft ID from `hint` and the exact calls in the inbox. Report the result. |
| `network_error` | Check service availability, origin and connectivity. Repeat reads once healthy. For a failed connection, check `scopes` before starting over. |

## Pairing statuses

Both waiting statuses are successful exits. The session lasts at most five
minutes from the original connection in Kagi.

- `waiting_code_match` means Kagi is waiting for the user to compare the code.
  If it matches, have them continue in Kagi and run `connect-finish <id>` again.
- `waiting_approval` means the agent has already sent its pairing proofs.
  Have the owner check the code and sign the grant, then repeat
  `connect-finish <id>`. Keep the same ID.
- `confirmed` means all selected grants passed the live owner check.

For a request link, verify each Safe with `read` after approval. If the link
only opens Agents, use the connection prompt there.

## Access checks

Only `active` permits a proposal. A missing grant is `pending` until the
script has observed it. If a previously observed grant disappears, the script
reports `expired` after its known expiry or `revoked` otherwise.
A missing local binding gives `access: null` on reads.

## Draft checks

Use lowercase or EIP-55 checksummed addresses, minimal hex values and even-length hex calldata.
Supply transfer amounts in integer base units. Preview and confirm with the
same service, Safe, calls and pairing. Only a matching acceptance receipt
establishes successful publication. A published draft still requires Safe
owner review and signatures.
