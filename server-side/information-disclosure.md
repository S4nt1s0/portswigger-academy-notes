# Information disclosure

[Back to index](../README.md) | Source: PortSwigger Web Security Academy, *Information disclosure*

Placeholder: `TARGET` is the vulnerable site.

## Description

The site reveals information it should not: other users' data, business data, or technical details about how it is built. The technical details rarely matter on their own, but they often supply the missing piece for a more serious attack.

**Causes**

- Internal content left in public pages, such as developer comments.
- Insecure configuration: debug features, verbose errors, default settings.
- Application design that answers differently depending on internal state.

**Severity** depends on what can be done with the information. A framework version matters if it has a known exploit. Credentials or personal data matter by themselves.

## How to detect it

| Source | What to try |
| --- | --- |
| Crawler files | `/robots.txt`, `/sitemap.xml` |
| Directory listings | Request folders without a file name |
| Comments in HTML and JavaScript | Burp: Engagement tools > Find comments |
| Error messages | Wrong types, missing parameters, special characters |
| Debug pages | `/phpinfo.php`, `/cgi-bin/phpinfo.php`, framework consoles |
| Backup files | `file.php~`, `.bak`, `.old`, `.swp` |
| Version control | `/.git/HEAD` |
| HTTP methods | `TRACE`, `OPTIONS` |
| Account pages | Does every piece of data check the user, or only the page? |

1. Browse normally with Burp and review comments and headers.
2. Run content discovery (Engagement tools > Discover content).
3. Fuzz parameters with Intruder and use Grep - Match for `error`, `invalid`, `SELECT`, `SQL`, `stack`.
4. Compare small differences in responses: length, time, message.

Do not look only for one type of flaw. Leaks usually appear while testing something else.

## How to fix or prevent it

1. Define what counts as sensitive, and make sure the whole team knows.
2. Show generic errors to users and keep the details in internal logs.
3. Turn off debug features, directory listing and unused methods in production.
4. Remove comments, backups and `.git` as part of the build, and scan for secrets automatically.
5. Understand the configuration of third-party components and disable what you do not use.
6. If a secret leaks, **rotate it**. Deleting it from the code does not remove it from history.

```nginx
# Nginx: block hidden files and backups
location ~ /\.(?!well-known) { deny all; }
location ~ (~|\.(bak|old|swp|orig))$ { deny all; }
server_tokens off;
autoindex off;
```

## Techniques and payloads

### 1. Provoke an error

**When:** a parameter expects a specific type.

**Identify:** a stack trace or a framework name and version.

```http
GET /item?itemId="example" HTTP/1.1
Host: TARGET
```

Then search for known vulnerabilities for that exact version.

Lab: Information disclosure in error messages (Apprentice)

### 2. Debug page linked from a comment

**When:** the HTML contains forgotten links or notes.

```html
<!-- <a href=/cgi-bin/phpinfo.php>Debug</a> -->
```

`phpinfo()` shows environment variables, which often include keys such as `SECRET_KEY`.

Lab: Information disclosure on debug page (Apprentice)

### 3. Source code in backup files

**When:** `robots.txt` or content discovery reveals a folder, or you know the name of a source file.

**Identify:** the server runs `.php` or `.java`, but sends unknown extensions as text.

```text
GET /robots.txt
GET /backup/
GET /backup/ReportFilter.java.bak
GET /index.php~
```

Look for connection strings, keys and calls that deserialize or run commands.

Lab: Source code disclosure via backup files (Apprentice)

### 4. Internal headers through TRACE

**When:** a page is restricted to local IPs, and a proxy adds a header with the client address.

**Identify:** `TRACE` returns the request as the server received it, with headers you did not send.

```http
TRACE /admin HTTP/1.1
Host: TARGET
```

Then send the header yourself:

```http
GET /admin HTTP/1.1
Host: TARGET
X-Internal-Client-IP: 127.0.0.1
```

In Proxy > Match and replace, add the header to every request so you can browse normally.

Lab: Authentication bypass via information disclosure (Apprentice)

### 5. Exposed .git folder

**When:** `/.git/HEAD` returns `ref: refs/heads/...`.

```bash
wget -r -np https://TARGET/.git/
cd TARGET && git log --oneline
git show COMMIT
```

Look for commits that "remove" secrets: the diff still shows the old value.

Lab: Information disclosure in version control history (Practitioner)

## Beyond the Academy

Additions that do not come from the Academy.

### More paths worth trying

```text
/.env  /.env.local  /config.json  /appsettings.json  /web.config
/.svn/entries  /.DS_Store  /.idea/workspace.xml
/actuator/env  /actuator/heapdump  /actuator/mappings
/server-status  /debug/pprof/  /_profiler/  /telescope
/swagger.json  /openapi.json  /graphql
/package.json  /composer.lock  /Dockerfile
```

### When .git has no directory listing

`wget -r` needs a listing. Without one, use a tool that rebuilds the repository from known objects:

```bash
git-dumper https://TARGET/.git/ output
```

### JavaScript and source maps

Look for `//# sourceMappingURL=` at the end of JS files. The `.map` file may contain the original source code. Also search bundles for API routes, keys and internal hosts.

### APIs that return too much

Compare what the screen shows with the full JSON. Password hashes, internal roles or other people's emails are common.

### Check secrets without abusing them

If you find a key, make the smallest read-only call that proves it is valid, for example `aws sts get-caller-identity`, and only if the rules of the engagement allow it. Then stop and report it.

### Avoiding weak reports

Version banners, missing headers or an internal IP usually have no value on their own. Show what they allow.

## Review questions

Self-check questions on the causes, limits and defences of this topic. Click one to see its answer.

<details>
<summary>Why is removing an exposed <code>.git</code> folder not enough?</summary>

Anyone may have downloaded it already, and secrets deleted from the current code remain in the history. The credentials that appear in any commit must be rotated, and the access logs reviewed.

</details>

<details>
<summary>When is a visible software version a vulnerability?</summary>

By itself it is informational. Distributions also backport security patches without changing the version number, so a match with a CVE list proves nothing. The finding is the vulnerability that can be demonstrated on that installation.

</details>

<details>
<summary>How should a leaked cloud key be validated?</summary>

With the least invasive read-only call, and only if the rules of the engagement allow it. For AWS, `aws sts get-caller-identity` shows which identity the key belongs to. Listing data or permissions goes further than proving that the key is valid, and needs explicit permission.

</details>

<details>
<summary>How can the <code>TRACE</code> method lead to an access control bypass?</summary>

It returns the request as the server received it, including headers added by the proxy. If one of them carries the client's IP address and the application uses it to identify internal users, sending the same header may give access, unless the proxy overwrites it.

</details>
