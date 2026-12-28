# Access control and IDOR

[Back to index](../README.md) | Source: PortSwigger Web Security Academy, *Access control*

Placeholders: `TARGET` is the vulnerable site, `VICTIM` is another user and `SESSION` is your low-privilege session cookie.

## Description

Access control decides whether an identified user may perform an action. It breaks when the server does not check, checks in the wrong place, or trusts data the user controls.

| Type | What should be restricted | When it breaks |
| --- | --- | --- |
| Vertical | Functions by role | A normal user does admin actions |
| Horizontal | Data of the same kind by owner | A user reads another user's data |
| Context-dependent | Actions by state | Steps done in the wrong order |

**IDOR** (insecure direct object reference) is the most common case: the request contains an object identifier, and the server returns the object without checking its owner. It can point to database records or static files.

Horizontal access becomes vertical when the victim is an administrator.

**Models worth knowing:** programmatic (privilege matrix), DAC (the owner delegates), MAC (central and not delegable) and RBAC (permissions through roles).

## How to detect it

1. **Get two accounts of the same role, plus one with more privileges** if possible.
2. Browse everything with the privileged account and save the requests.
3. **Repeat each request with the low-privilege session**, and without any session.
4. Change every identifier: `id`, `user`, `account`, file names, GUIDs, and values in JSON, cookies and headers.
5. Look at the **body of redirects and errors** in Burp. The browser hides it.
6. Search for hidden functions in `robots.txt`, JavaScript and with a wordlist.
7. Test every step of multi-step processes separately.
8. Try alternative methods, paths and headers.

| Observation | Meaning |
| --- | --- |
| Another user's data in the response | IDOR confirmed |
| `302` to login, with content in the body | The check happens after generating the page |
| Plain `403`, different from the application's style | A front-end blocks it: try to bypass the path |
| Changing the method gives "missing parameter" instead of "unauthorized" | The control depends on the method |

## How to fix or prevent it

1. **Deny by default**, unless the resource is public.
2. Use one central mechanism, and make developers declare the access of each resource.
3. **Check ownership on every request**, in the query itself.
4. Take identity and role from the server-side session, never from cookies, hidden fields or parameters.
5. Hiding a URL or using GUIDs is not access control.
6. Do not decide by `Referer`, location or HTTP method.
7. Audit and test access controls regularly.

Vulnerable:

```python
invoice = db.execute("SELECT * FROM invoices WHERE id = ?",
                     (request.args["id"],)).fetchone()
```

Fixed:

```python
invoice = db.execute("SELECT * FROM invoices WHERE id = ? AND owner_id = ?",
                     (request.args["id"], session["user_id"])).fetchone()
if invoice is None:
    abort(404)
```

## Techniques and payloads

### 1. Unprotected admin function

**When:** the only protection is that nobody links to the page.

**Identify:** the path appears in `robots.txt` or in JavaScript that every user downloads.

```text
GET /robots.txt
GET /admin-panel-old
```

```javascript
if (isAdmin) { adminPanelTag.setAttribute('href', '/admin-x7k2q'); }
```

Labs:

- Unprotected admin functionality (Apprentice)
- Unprotected admin functionality with unpredictable URL (Apprentice)

### 2. Role stored on the client

**When:** a cookie, hidden field or parameter describes your role.

```text
Cookie: session=SESSION; Admin=true
GET /home.jsp?role=1
```

Lab: User role controlled by request parameter (Apprentice)

### 3. Role accepted in a profile update

**When:** the response to an update shows more fields than you sent.

**Identify:** the JSON response includes `accessLevel`, `isAdmin` or similar. Add it to your request.

```json
{"email":"me@example.com","accessLevel":2}
```

Lab: User role can be modified in user profile (Apprentice)

### 4. Change the user identifier

**When:** the account page takes the user from the URL.

```http
GET /profile?id=VICTIM HTTP/1.1
Host: TARGET
Cookie: session=SESSION
```

If the ID is a GUID, look for it where users are mentioned: posts, comments, messages, reviews.

If the response redirects, read its body in Repeater anyway.

If the page contains a password in a masked field, it is in the HTML in plain text.

Labs:

- User ID controlled by request parameter (Apprentice)
- User ID controlled by request parameter, with unpredictable user IDs (Apprentice)
- User ID controlled by request parameter with data leakage in redirect (Apprentice)
- User ID controlled by request parameter with password disclosure (Apprentice)

### 5. IDOR in static files

**When:** downloads use incremental names.

```http
GET /download-transcript/§1§.txt HTTP/1.1
Host: TARGET
```

Lab: Insecure direct object references (Apprentice)

### 6. Bypass a front-end block with a URL header

**When:** a proxy blocks the path, and the framework supports headers that replace the URL.

**Identify:** request `/` with an invalid path in the header. If you get "not found", the header is being used.

```http
GET / HTTP/1.1
Host: TARGET
X-Original-URL: /invalid
```

Then use the real path. Parameters go in the real query string:

```http
GET /?username=VICTIM HTTP/1.1
Host: TARGET
X-Original-URL: /admin/delete
```

Also try `X-Rewrite-URL`.

Lab: URL-based access control can be circumvented (Practitioner)

### 7. Change the HTTP method

**When:** the rule covers one URL and one method.

**Identify:** an invented method such as `POSTX` changes the error from "unauthorized" to something else.

```http
GET /admin-roles?username=me&action=upgrade HTTP/1.1
Host: TARGET
Cookie: session=SESSION
```

Lab: Method-based access control can be circumvented (Practitioner)

### 8. Unprotected final step

**When:** an action asks for confirmation, and only the first steps check the role.

**Identify:** repeat the confirmation request with your low-privilege session.

```http
POST /admin-roles HTTP/1.1
Host: TARGET
Cookie: session=SESSION

action=upgrade&confirmed=true&username=me
```

Lab: Multi-step process with no access control on one step (Practitioner)

### 9. Control based on the Referer

**When:** the main page is protected, but its sub-pages only look at where you come from.

**Identify:** the same request works with the header and fails without it.

```http
GET /admin-roles?username=me&action=upgrade HTTP/1.1
Host: TARGET
Cookie: session=SESSION
Referer: https://TARGET/admin
```

Lab: Referer-based access control (Practitioner)

### 10. Path matching differences

**When:** the access rule and the router interpret the path differently. The theory explains it without a dedicated lab.

```text
/ADMIN/DELETEUSER
/admin/deleteUser/
/admin/deleteUser.anything
```

The last one is suffix pattern matching, which Spring enabled by default before version 5.3.

## Beyond the Academy

Additions that do not come from the Academy.

### Automate the comparison

The Autorize or Auth Analyzer extensions repeat every request you make with another session and mark the ones that return the same. It is the most efficient way to cover a large application.

### More ways to send an identifier

```text
id=123&id=456                 duplicated parameter
{"id":[456]}                  array
{"id":{"id":456}}             nested object
/api/users/me  ->  /api/users/456
/api/v2/users/456  ->  /api/v1/users/456
/users/456.json
```

### IDOR beyond reading

Try `PUT`, `PATCH` and `DELETE` on the same resource. Also exports, notifications, shared links, attachments, and second-order cases: you save another user's ID and a later process uses it.

### Identifiers that look random

UUID version 1 contains time and MAC address, so it can be predicted. MongoDB ObjectIDs include a timestamp and a counter. Values in Base64 or simple hashes of a number can be rebuilt.

### More bypasses for a 403

```text
/admin/.       //admin//      /./admin/./     /admin%20
/%61dmin       /admin;x=1     /x/..;/admin    /admin%09
```

`..;/` works when a proxy forwards it untouched and Tomcat treats `;` as a path parameter.

### Avoiding false positives

- Make sure the data is really private and not visible to everyone by design.
- A `200` may contain an error message, or your own data. Compare the content.
- Use only your own accounts as victim, and stop at the first proof.

## Review questions

Self-check questions on the causes, limits and defences of this topic. Click one to see its answer.

<details>
<summary>Why is a random UUID not an access control?</summary>

It only makes the identifier hard to guess. UUIDs leak through other API responses, shared links, emails and logs, and the server still returns the object to anyone who has the value. The leak changes the severity of the finding, not its cause: the missing ownership check.

</details>

<details>
<summary><code>/admin</code> returns <code>403</code>. Why does it matter which component answers?</summary>

If the front-end blocks the path, a difference in interpretation may avoid it: `X-Original-URL`, letter case, a trailing slash, encoding or request smuggling. If the application itself blocks it, those tricks rarely help, and it is better to look for the functions behind the panel that lack their own check.

</details>

<details>
<summary>Should the server return <code>403</code> or <code>404</code> for another user's object?</summary>

`404` avoids confirming that the object exists, which matters when identifiers are guessable. Consistency is the important part: if missing objects return `404` and forbidden ones return `403`, the difference allows enumeration.

</details>

<details>
<summary>Why do ownership checks written in each controller tend to fail over time?</summary>

Each new endpoint, export or API version has to remember the check, and one omission is enough. It is safer to deny by default and to put the rule where data is read, for example with the owner in the query (`WHERE id = ? AND owner_id = ?`), a central policy layer or row-level security in the database. Automated tests with a second user detect regressions.

</details>
