# Web cache deception

[Back to index](../README.md) | Source: PortSwigger Web Security Academy, *Web cache deception*

Placeholders: `TARGET` is the vulnerable site and `EXPLOIT-SERVER` is a server you control. `/profile` represents any page with private data.

## Description

The victim visits a manipulated URL. The origin server returns the victim's private page, but the cache believes it is a static file and stores it. The attacker then requests the same URL and reads the copy.

It is caused by the **cache and the origin interpreting the same URL differently**.

| | Web cache deception | Web cache poisoning |
| --- | --- | --- |
| What is abused | Cache rules | Cache keys |
| What is stored | The victim's private data | The attacker's malicious content |
| Who reads it | The attacker | Other users |

**Types of cache rules**

| Rule | Example |
| --- | --- |
| Static extension | Ends in `.js`, `.css`, `.ico` |
| Static directory | Starts with `/static`, `/assets`, `/public` |
| Exact file name | `/robots.txt`, `/favicon.ico`, `/index.html` |

**Types of discrepancy**

| Discrepancy | Example | Origin sees | Cache sees |
| --- | --- | --- | --- |
| Path mapping | `/profile/x.js` | `/profile` | `/profile/x.js` |
| Delimiter | `/profile;x.js` | `/profile` | `/profile;x.js` |
| Decoding | `/profile%23x.css` | `/profile` | `/profile%23x.css` |
| Origin normalizes | `/static/..%2fprofile` | `/profile` | `/static/..%2fprofile` |
| Cache normalizes | `/profile;%2f%2e%2e%2fstatic` | `/profile` | `/static` |

## How to detect it

**Preparation**

- Choose a `GET` page with private data. Look at the raw response, because the data may not be visible on the page.
- Use a different cache buster in each request (`?cb=1`, `?cb=2`). Param Miner does it with "Add dynamic cachebuster".

**Know if a response is cached**

| Signal | Meaning |
| --- | --- |
| `X-Cache: miss`, then `hit` | It has been stored |
| `X-Cache: dynamic` | Normally not cached |
| `Cache-Control: public, max-age=30` | Suggests it can be cached, but does not prove it |
| Much faster second response | Possible cache |

**Decision steps**

1. `/profile/abc`: does it return the private page? Path mapping.
2. `/profileabc`: reference response, which must be an error.
3. `/profile§§abc` with a list of delimiters: which ones return the private page? Disable URL encoding in Intruder.
4. `/aaa/..%2fprofile`: does it work? The origin normalizes.
5. `/aaa/..%2fassets/file.js`: is it still cached? The cache may normalize.
6. `/assets/aaa`: cached even though it does not exist? There is a directory rule.
7. `/robots.txt`: cached? There may be a file name rule.

## How to fix or prevent it

1. Send `Cache-Control: no-store, private` on every dynamic page.
2. Configure the CDN so that its rules **do not override** `Cache-Control`.
3. Enable the CDN's protection, which checks that `Content-Type` matches the extension (for example, Cloudflare's Cache Deception Armor).
4. Make sure the cache and the origin interpret URLs in the same way.

```http
HTTP/1.1 200 OK
Content-Type: text/html
Cache-Control: no-store, private
```

In the application, return `404` for unexpected path suffixes instead of ignoring them.

## Techniques and payloads

Delivery is the same in all cases. Use a new value each time, so the victim does not receive your own copy:

```html
<script>document.location="https://TARGET/PAYLOAD"</script>
```

Then request the same URL **from Repeater**, before it expires. A browser without a session may redirect you and hide the result.

### 1. Path mapping

**When:** the origin ignores extra segments, as in REST routes.

**Identify:** `/profile/abc` returns your data, and `/profile/abc.js` changes from `miss` to `hit`.

```text
/profile/wcd.js
```

Lab: Exploiting path mapping for web cache deception (Apprentice)

### 2. Delimiters

**When:** extra segments give `404`, but the origin cuts the path at some character.

**Identify:** `/profile;abc` returns your data and `/profileabc` does not.

```text
/profile;wcd.js
```

Some known delimiters:

| Character | Technology |
| --- | --- |
| `;` | Java Spring (matrix variables) |
| `.` | Ruby on Rails (response format) |
| `%00` | OpenLiteSpeed |

`?` rarely works because the cache uses it too, and `#` is never sent by the browser. Try the encoded versions: `%23`, `%3f`, `%00`, `%0a`, `%09`. PortSwigger publishes a delimiter list for this purpose.

Lab: Exploiting path delimiters for web cache deception (Practitioner)

### 3. The origin normalizes the path

**When:** there is a rule for a static directory.

**Identify:** `/aaa/..%2fprofile` returns your data, and `/assets/aaa` is cached.

```text
/assets/..%2fprofile?wcd
```

The slash must be encoded, or the victim's browser will resolve `../` before sending the request.

Lab: Exploiting origin server normalization for web cache deception (Practitioner)

### 4. The cache normalizes the path

**When:** the cache resolves `..%2f`, but the origin does not. You also need a delimiter that **only the origin** uses.

**Identify:** `/aaa/..%2fassets/file.js` is still cached, and `/assets/..%2ffile.js` is not.

```text
/profile%23%2f%2e%2e%2fassets?wcd
```

The origin cuts at `%23`. The cache resolves the path up to `/assets`. Encode the whole sequence.

Lab: Exploiting cache server normalization for web cache deception (Practitioner)

### 5. Exact file name

**When:** no directories or extensions are cached, but `/robots.txt` is.

**Identify:** `/aaa/..%2frobots.txt` is cached, so the cache normalizes.

```text
/profile;%2f%2e%2e%2frobots.txt?wcd
```

The stored page may contain a **CSRF token**, which lets you perform actions as the victim even if there is no other secret.

Lab: Exploiting exact-match cache rules for web cache deception (Expert)

## Beyond the Academy

Additions that do not come from the Academy.

### Cache headers by provider

| Provider | Header |
| --- | --- |
| Cloudflare | `CF-Cache-Status: HIT / MISS / DYNAMIC` |
| CloudFront | `X-Cache: Hit from cloudfront` |
| Akamai | `X-Cache: TCP_HIT` (needs the `Pragma: akamai-x-cache-on` debug header, which is often disabled) |
| Fastly, Varnish | `X-Served-By`, `X-Cache-Hits`, `Age` |

`Age` greater than 0 is a good general signal.

### What to look for in the stored page

- API keys, session tokens, CSRF tokens and OAuth codes.
- Personal data in JSON embedded in the HTML.
- API responses: `/api/me;x.css` or `/api/auth/session/x.js` are often more valuable than the HTML page.

### Limits to check

- **SameSite**: with `Lax`, the cookie is sent in top-level navigation, as in the payload above, but not in images or iframes.
- **Geography**: a CDN stores a copy per location. You may need to be in the same region as the victim.
- **`Vary: Cookie`**: may separate the copies by user.
- **Authorization header**: if the session travels in that header, simple navigation will not send it.

### Avoiding false positives

Test with **two accounts of your own**: visit the URL with account A, and request it without cookies from another client. If you see A's data, it is confirmed. A `hit` alone does not prove that private data is exposed.

### Care with real users

Never use real victims. Always add a unique cache buster, so you do not store your page at a URL used by others.

## Review questions

Self-check questions on the causes, limits and defences of this topic. Click one to see its answer.

<details>
<summary>How does web cache deception differ from web cache poisoning?</summary>

In deception, the cache stores the victim's private response and the attacker reads it. In poisoning, the cache stores a response manipulated by the attacker and the victim receives it. One breaks confidentiality directly, and the other delivers an attack.

</details>

<details>
<summary>What role do path delimiters play?</summary>

The origin and the cache may disagree on where the path ends. In `/account;x.css`, a Java framework may treat `;x.css` as a path parameter and return `/account`, while the cache sees a `.css` file and stores it.

</details>

<details>
<summary>The private page sends <code>Cache-Control: private</code>. Can it still be stored?</summary>

Yes, if a cache rule ignores the header. CDNs allow rules based on extension or folder that override the origin's instructions. The configuration of the cache has to be checked together with the headers of the application.

</details>

<details>
<summary>How can the finding be proved without affecting other users?</summary>

Use two accounts of the tester and a unique URL. The first account opens the link, and a client without a session then requests the same URL. If it receives the first account's data, the attack is proved. A header such as `X-Cache: hit` is only an indication.

</details>

## References

- [Gotta Cache 'em all: bending the rules of web cache exploitation](https://portswigger.net/research/gotta-cache-em-all)
