# AuthzMatrix — read-only authorization matrix

`AuthzMatrix` tests broken object-level authorization (BOLA) and the read side of
broken function-level authorization (BFLA) by sending **the same request under
several identities** and comparing the responses against a baseline control.

It is the identity axis counterpart of `IdorDiff`:

| Tool        | What varies   | Question answered                                   |
|-------------|---------------|-----------------------------------------------------|
| `IdorDiff`  | object id     | do different ids return different objects?          |
| `AuthzMatrix` | identity    | can identity B read what the baseline cannot?       |

## What it does

1. Validates the input **before sending anything**: `GET`/`HEAD` only, 2–8 unique
   identities, and a baseline identity (explicit, or the first identity with no
   auth headers).
2. Sends the same `url` once per identity, **twice per identity** for stability.
   Every request is read-only, has no shared cookie jar, and does not inherit
   per-host pinned session headers, so each identity stands alone.
3. Records `status`, body length, body fingerprint, and elapsed time per repeat.
4. Emits **CONFIRMED** only when all of the following hold:
   - a non-baseline identity gets a stable **HTTP 200** whose body differs from
     the baseline control body;
   - that body either echoes the object identifier from the URL path (last
     numeric/UUID segment) **or** contains one of `sensitive_fields`;
   - both repeats of that identity return the same fingerprint.
5. Otherwise emits **NOT CONFIRMED** with a per-identity measurement table
   (identity, header *names*, status, length, fingerprint, stability, match
   reason) and an explicit statement of the control comparison that drove the
   verdict.

Redirects are not followed, no writes are issued, and nothing is exfiltrated.

## Credential handling

Identity header values are secrets. They are **never** written to the result,
the detail text, or an error. The table shows only header names:

```
 userA      Authorization=<redacted>               200     58    a1b2c3d4e5f6  yes     differs from baseline; id-echo "1"
```

A final redaction pass also removes any header value that a server might echo
into a response body or an error string.

## What it does not do

- **No write-based BFLA.** It never sends `POST`, `PUT`, `PATCH`, or `DELETE`;
  those methods are rejected before a request is sent. Privilege-escalation
  actions (creating an admin, changing a role, deleting another user's object)
  are out of scope for this tool.
- **No token forgery.** It does not mint, guess, sign, or mutate tokens. It only
  replays header sets the caller supplies. A missing/invalid token is a
  legitimate identity, not something the tool tries to fix.
- **No ownership proof.** The tool cannot know whether a non-baseline identity
  owns the object it successfully reads. A `userA` 200 against an anon 403 can be
  normal authenticated access to `userA`'s own object.
- **No exploitation.** It does not exfiltrate data, modify state, or attempt
  denial of service.

## Interpreting CONFIRMED

`CONFIRMED` means: **a measured control differential exists** — one identity read
a representation that the baseline identity did not, with the object id or a
sensitive field present, reproducibly. It is evidence to investigate, not proof
of full impact.

Before reporting, establish:

1. the object is not owned by that identity (e.g. the id belongs to another
   account);
2. the exposed fields are actually sensitive in the application's context;
3. the endpoint is not intentionally public for that identity.

If any of those fail, downgrade the finding or report it as expected behavior.
