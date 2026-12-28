# PortSwigger Academy notes (unofficial)

[![Checks](https://github.com/S4nt1s0/portswigger-academy-notes/actions/workflows/checks.yml/badge.svg)](https://github.com/S4nt1s0/portswigger-academy-notes/actions/workflows/checks.yml)

Cheat sheets on web vulnerabilities for pentesting with Burp Suite and for preparing the BSCP exam: how to detect each vulnerability, how to exploit it with minimal payloads, and how to fix it.

They summarize the topics of the Web Security Academy by [PortSwigger](https://portswigger.net/), with one note per topic, 32 in total. They also add:

- **Common false positives**, in most notes: what looks like a vulnerability but is not, and what evidence proves it.
- **Vulnerable and fixed code**, in most notes, to explain the cause and the solution.
- **AI attack surface:** [MCP servers](advanced/mcp.md), including the 2026-07-28 version of the protocol, and [web LLM attacks](advanced/web-llm.md).

To see what a note looks like, open [HTTP request smuggling](advanced/http-request-smuggling.md) or [SQL injection](server-side/sql-injection.md).

> [!IMPORTANT]
> This is an unofficial project. It is not affiliated with, sponsored by or endorsed by PortSwigger. See [Credits](#credits).

> [!WARNING]
> Only test systems that you own or have written permission to test.

## Contents

- [How to use these notes](#how-to-use-these-notes)
- [Quick reference](#quick-reference)
- [Topics](#topics)
- [Scope and limits](#scope-and-limits)
- [Credits](#credits)
- [License](#license)

## How to use these notes

The [Quick reference](#quick-reference) maps common observations to the related techniques. [Topics](#topics) lists every note by category.

| Section of each note | What it contains |
| --- | --- |
| Description | What it is, why it happens and its variants |
| How to detect it | Tests in order, and what each result means |
| How to fix or prevent it | Measures, with vulnerable and fixed code in most notes |
| Techniques and payloads | When each technique applies, how to identify it, and a minimal payload |
| Beyond the Academy | Extra techniques, tools and common false positives |
| Review questions | Questions with short answers on causes, limits and defences. Click one to see its answer |
| References | PortSwigger research cited by the topic, with links, when there is any |

Replace placeholders such as `TARGET`, `COLLABORATOR` and `EXPLOIT-SERVER` with your own values. Each note lists the ones it uses.

## Quick reference

Common indicators and the techniques usually associated with them. The list is a starting point for testing: it is not exhaustive, and an indicator does not confirm a vulnerability.

### Inputs

| Indicator | Related techniques |
| --- | --- |
| A parameter with a URL or a hostname | [SSRF](server-side/ssrf.md), open redirect ([DOM-based](client-side/dom-based.md)) |
| A parameter with a file name | [Path traversal](server-side/path-traversal.md) |
| A numeric ID or GUID | [Access control](server-side/access-control.md) |
| Input reflected in the HTML | [XSS](client-side/xss.md), [SSTI](advanced/ssti.md) |
| An error or change when adding `'` | [SQL injection](server-side/sql-injection.md), [NoSQL injection](server-side/nosql-injection.md) |
| A JSON body | [NoSQL injection](server-side/nosql-injection.md), [API testing](server-side/api-testing.md) (mass assignment), [Prototype pollution](advanced/prototype-pollution.md) |
| XML, SVG, DOCX or SOAP | [XXE injection](server-side/xxe.md) |
| A function that uses system tools (ping, email, conversion) | [OS command injection](server-side/os-command-injection.md) |
| A file upload | [File upload](server-side/file-upload.md) |
| Prices, quantities, coupons or steps | [Business logic](server-side/business-logic.md), [Race conditions](server-side/race-conditions.md) |
| A single-use or rate limit | [Race conditions](server-side/race-conditions.md) |

### Sessions and identity

| Indicator | Related techniques |
| --- | --- |
| A login, 2FA or password reset | [Authentication](server-side/authentication.md), [Host header](advanced/http-host-header.md) |
| A token that starts with `eyJ` | [JWT](advanced/jwt.md) |
| "Log in with..." or `redirect_uri` | [OAuth](advanced/oauth.md) |
| A cookie that starts with `rO0`, `O:`, `gASV` or `BAh` | [Insecure deserialization](advanced/insecure-deserialization.md) |
| A sensitive action without a token | [CSRF](client-side/csrf.md) |
| A page that can be framed | [Clickjacking](client-side/clickjacking.md) |
| `Access-Control-Allow-Credentials: true` | [CORS](client-side/cors.md) |

### Infrastructure

| Indicator | Related techniques |
| --- | --- |
| `X-Cache`, `Age` or `CF-Cache-Status` | [Web cache poisoning](advanced/web-cache-poisoning.md), [Web cache deception](server-side/web-cache-deception.md) |
| A proxy or CDN in front of the server | [Request smuggling](advanced/http-request-smuggling.md), [Host header](advanced/http-host-header.md) |
| Response that changes with the `Host` header | [Host header](advanced/http-host-header.md) |
| Verbose errors, `.git`, backups | [Information disclosure](server-side/information-disclosure.md) |
| `/admin` returns 401 or 403 | [Access control](server-side/access-control.md), [Request smuggling](advanced/http-request-smuggling.md) |

### Specific technologies

| Indicator | Related techniques |
| --- | --- |
| `/graphql` or `query` in the body | [GraphQL](advanced/graphql.md) |
| `/api`, Swagger or OpenAPI | [API testing](server-side/api-testing.md) |
| `101 Switching Protocols` | [WebSockets](client-side/websockets.md) |
| `postMessage`, `location.hash`, `innerHTML` in the JavaScript | [DOM-based vulnerabilities](client-side/dom-based.md) |
| Node.js or functions that merge objects | [Prototype pollution](advanced/prototype-pollution.md) |
| A chat or an AI assistant | [Web LLM attacks](advanced/web-llm.md) |
| `/mcp` or JSON-RPC with `tools/list` | [MCP](advanced/mcp.md) |
| Data in unusual formats or encodings | [Essential skills](advanced/essential-skills.md) |

## Topics

### Server-side

| Topic | Labs |
| --- | --- |
| [Access control and IDOR](server-side/access-control.md) | 13 |
| [API testing](server-side/api-testing.md) | 5 |
| [Authentication vulnerabilities](server-side/authentication.md) | 14 |
| [Business logic vulnerabilities](server-side/business-logic.md) | 12 |
| [File upload vulnerabilities](server-side/file-upload.md) | 7 |
| [Information disclosure](server-side/information-disclosure.md) | 5 |
| [NoSQL injection](server-side/nosql-injection.md) | 4 |
| [OS command injection](server-side/os-command-injection.md) | 5 |
| [Path traversal](server-side/path-traversal.md) | 6 |
| [Race conditions](server-side/race-conditions.md) | 6 |
| [SQL injection (SQLi)](server-side/sql-injection.md) | 18 |
| [Server-side request forgery (SSRF)](server-side/ssrf.md) | 7 |
| [Web cache deception](server-side/web-cache-deception.md) | 5 |
| [XML external entity (XXE) injection](server-side/xxe.md) | 9 |

### Client-side

| Topic | Labs |
| --- | --- |
| [Clickjacking](client-side/clickjacking.md) | 5 |
| [Cross-origin resource sharing (CORS)](client-side/cors.md) | 3 |
| [Cross-site request forgery (CSRF)](client-side/csrf.md) | 11 |
| [Cross-site scripting (XSS)](client-side/xss.md) | 30 |
| [DOM-based vulnerabilities](client-side/dom-based.md) | 7 |
| [WebSockets](client-side/websockets.md) | 3 |

### Advanced

| Topic | Labs |
| --- | --- |
| [Essential skills](advanced/essential-skills.md) | 2 |
| [GraphQL API vulnerabilities](advanced/graphql.md) | 5 |
| [HTTP Host header attacks](advanced/http-host-header.md) | 7 |
| [HTTP request smuggling](advanced/http-request-smuggling.md) | 22 |
| [Insecure deserialization](advanced/insecure-deserialization.md) | 10 |
| [JWT attacks](advanced/jwt.md) | 8 |
| [MCP server vulnerabilities](advanced/mcp.md) | 6 |
| [OAuth authentication vulnerabilities](advanced/oauth.md) | 6 |
| [Prototype pollution](advanced/prototype-pollution.md) | 10 |
| [Server-side template injection (SSTI)](advanced/ssti.md) | 7 |
| [Web cache poisoning](advanced/web-cache-poisoning.md) | 13 |
| [Web LLM attacks](advanced/web-llm.md) | 8 |

## Scope and limits

- The notes cover the 279 labs that the Academy had in December 2026. Each lab is cited by name under the technique it practises.
- They are not lab solutions. Each payload shows one idea. Names and parameters are examples: most are different from those in the labs, although common ones may match.
- Six labs have no written solution from PortSwigger: four on AI-powered scanners, *0.CL request smuggling*, and *Discovering vulnerabilities quickly with targeted scanning*. Their notes are based on the theory and the lab description.
- The notes are a summary, not a complete methodology. For full coverage, use them together with the original material and a testing standard such as the OWASP Web Security Testing Guide.
- Behaviour changes between versions of browsers, frameworks and servers. Verify each technique on the target before reporting a finding.

## Credits

- The topics, the labs and the original learning material are the work of [PortSwigger](https://portswigger.net/) and the authors of the Web Security Academy. All rights to that material belong to them. To learn these techniques properly, use the original and do the labs.
- The research articles listed under "References" belong to their authors.
- PortSwigger, Burp Suite and Web Security Academy are names of PortSwigger Ltd, used here only to identify the source.
- The notes were written with the help of AI. Corrections are welcome through issues.

## License

The original text of these notes is licensed under [CC BY-NC 4.0](LICENSE): you can share and adapt it for non-commercial purposes if you give credit.

This license covers only the contributions of this project. It does not cover the material of PortSwigger or of any other third party, which keeps its own terms.
