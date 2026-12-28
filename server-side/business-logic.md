# Business logic vulnerabilities

[Back to index](../README.md) | Source: PortSwigger Web Security Academy, *Business logic vulnerabilities*

Placeholders: `TARGET` is the vulnerable site and `ALLOWED-DOMAIN` is an email domain with extra privileges.

## Description

The code works as written, but its rules can be abused. Developers assumed users would behave in a certain way, and nothing checks it. Scanners rarely find these flaws, because you need to understand what the application is for.

The impact depends on the function affected: buying for free, privilege escalation, or taking over accounts.

**Typical wrong assumptions**

| Assumption | How it breaks |
| --- | --- |
| "The browser validates it" | Edit the request with a proxy |
| "Values will be reasonable" | Negative, huge, very long or wrongly typed values |
| "Once verified, always trusted" | Change the data after the check |
| "Mandatory parameters always arrive" | Remove the parameter |
| "Steps happen in order" | Skip, repeat or drop steps |
| "The discount condition stays true" | Change the order after applying it |
| "Only we can produce encrypted values" | Use another feature as an encryption oracle |
| "Everyone reads an email address the same way" | Parser discrepancies |

## How to detect it

1. **Learn the rules first.** Write down what must never happen: paying less, seeing other data, skipping approval.
2. **For each numeric value**, try `0`, `-1`, decimals, very large numbers and text.
3. **For each text field**, try a very long value and see whether it is cut or transformed.
4. **Remove parameters one at a time**: first the value, then also the name. Include cookies. Follow the process to the end every time.
5. **For each multi-step flow**, repeat, skip and reorder requests, and drop redirects.
6. **For each limit or discount**, look at when it is checked, and change the state afterwards.
7. **Read errors carefully.** Unexpected states often reveal internal details.

## How to fix or prevent it

1. Document the assumptions of each flow and **check them on the server**, including the sensible range of every value.
2. Take prices, roles and user identity from the server, never from the request.
3. Apply the same rules at every entry point. Changing an email needs the same verification as registering it.
4. Model multi-step processes as a state machine, with a safe default (least privilege) if a step is missing.
5. Recalculate discounts and totals at the moment of payment.
6. Use different keys and a context label for each encrypted value, with authenticated encryption.
7. Keep code clear and document dependencies, so reviewers can see what should happen.

Vulnerable, because a negative amount passes the check:

```php
if ($_POST['amount'] <= $user->getBalance()) { transfer($_POST['amount']); }
```

Fixed:

```php
$amount = filter_var($_POST['amount'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if ($amount === false) { reject(); }

$db->beginTransaction();
$debit = $db->prepare('UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?');
$debit->execute([$amount, $fromId, $amount]);
if ($debit->rowCount() !== 1) { $db->rollBack(); reject(); }
$credit = $db->prepare('UPDATE accounts SET balance = balance + ? WHERE id = ?');
$credit->execute([$amount, $toId]);
if ($credit->rowCount() !== 1) { $db->rollBack(); reject(); }
$db->commit();
```

`reject()` must end the request, and `$fromId` comes from the session. The balance is checked and reduced in the same statement: reading it first and transferring afterwards would leave a [race condition](race-conditions.md). The second check cancels the transfer if the destination account does not exist.

## Techniques and payloads

### 1. Client-controlled price

**When:** the request that adds a product includes its price.

**Identify:** change it and reload the cart.

```http
POST /cart HTTP/1.1
Host: TARGET

itemId=1&quantity=1&price=1
```

Lab: Excessive trust in client-side controls (Apprentice)

### 2. Negative quantity

**When:** the price is safe, but the quantity has no lower limit.

**Identify:** the cart shows a negative quantity or total.

```text
itemId=2&quantity=-10
```

A negative line compensates for the item you want. Usually only the final total is checked.

Lab: High-level logic vulnerability (Apprentice)

### 3. Integer overflow

**When:** each request has a maximum, but the total does not.

**Identify:** repeat the request with Intruder (null payloads, one concurrent request) and watch the total turn negative after 2,147,483,647.

```text
itemId=1&quantity=99
```

Prices are often stored in cents, so the limit arrives sooner than it seems.

Lab: Low-level logic flaw (Practitioner)

### 4. Coupons applied in alternation

**When:** the application rejects a repeated coupon by looking only at the last one.

```text
coupon=CODE-A
coupon=CODE-B
coupon=CODE-A
```

Lab: Flawed enforcement of business rules (Apprentice)

### 5. Discount turned into money

**When:** discounts apply to something with cash value, such as gift cards.

**Identify:** one complete cycle (buy with discount, redeem) leaves you with more balance than before.

Automate it with a Burp macro that extracts the code from one response and uses it in the next request.

Lab: Infinite money logic flaw (Practitioner)

### 6. Unverified email change

**When:** privileges depend on the email domain, and only registration verifies the address.

```http
POST /profile/email HTTP/1.1
Host: TARGET

email=me@ALLOWED-DOMAIN
```

Lab: Inconsistent security controls (Apprentice)

### 7. Truncated values

**When:** a long value is stored cut, for example to 255 characters.

**Identify:** register a very long email and check how it appears in your profile.

Make the cut fall exactly after the domain you want. The email is delivered to your subdomain, but the stored value ends in the trusted one:

```text
AAAA...AAAA@ALLOWED-DOMAIN.your-domain.com
                         ^ character 255
```

Lab: Inconsistent handling of exceptional input (Practitioner)

### 8. Remove a mandatory parameter

**When:** one endpoint serves several roles or functions.

**Identify:** the request still works without the parameter.

Without `current-password`, the server takes the administrator's path:

```text
username=administrator&new-password-1=New1!&new-password-2=New1!
```

Lab: Weak isolation on dual-use endpoint (Practitioner)

### 9. Jump to the final step

**When:** a confirmation page completes the operation.

**Identify:** do one legitimate purchase and save the confirmation request. Then repeat it with another cart.

```http
GET /cart/order-confirmation?order-confirmed=true HTTP/1.1
Host: TARGET
```

Lab: Insufficient workflow validation (Practitioner)

### 10. Drop a step in the login

**When:** the role is assigned in an intermediate page after login.

**Identify:** intercept, drop `GET /role-selector` and go to the home page. If the default role is privileged, you get it.

Lab: Authentication bypass via flawed state machine (Practitioner)

### 11. Encryption oracle

**When:** one feature encrypts your input and another shows a decrypted value, both with the same key.

**Identify:** paste one encrypted cookie into another one. If the page shows its plain text, you can decrypt. If you control what gets encrypted, you can also forge.

With a block cipher that adds a known prefix, pad your input so that the prefix fills whole blocks, then delete those blocks:

```text
prefix (23 bytes) + padding (9) = 32 bytes = 2 blocks of 16
xxxxxxxxxadministrator:TIMESTAMP
```

URL-decode, Base64-decode, delete the first 32 bytes, encode again.

Lab: Authentication bypass via encryption oracle (Practitioner)

### 12. Email parser discrepancies

**When:** access depends on the email domain, and the validator and the mail library read the address differently.

**Identify:** send an address with an encoded word. If one encoding is rejected, try another.

```text
=?iso-8859-1?q?=61=62=63?=foo@ALLOWED-DOMAIN
=?utf-8?q?=61=62=63?=foo@ALLOWED-DOMAIN
=?utf-7?q?&AGEAYgBj-?=foo@ALLOWED-DOMAIN
```

If UTF-7 is accepted, hide your own address. `&AEA-` is `@` and `&ACA-` is a space:

```text
=?utf-7?q?attacker&AEA-YOUR-DOMAIN&ACA-?=@ALLOWED-DOMAIN
```

The validator sees the allowed domain, and the mail goes to `attacker@YOUR-DOMAIN`.

Lab: Bypassing access controls using email address parsing discrepancies (Expert)

## Beyond the Academy

Additions that do not come from the Academy.

### Questions that find real bugs

- What happens after a cancellation or refund once the benefit has been used? Do loyalty points stay?
- Can the cart, the currency or the address be changed between payment and confirmation?
- Does the free trial restart with `me+1@example.com` or by deleting the account?
- Are limits per account, per card, per device, or per session?
- Can users approve their own requests, invite themselves or vote for themselves?
- Does the mobile app or an old API version apply the same rules?

### More unusual values

```text
0.001    1e3    1e-7    -0    00001    " 1"    [1]    {"a":1}    null    NaN    true
```

Rounding matters: buying many units of `0.004` may cost zero.

### Combine with race conditions

A rule that is correct for one request may fail with twenty in parallel: coupons, withdrawals, invitations.

### Email normalisation

Test `Victim@example.com` against `victim@example.com`, dots and `+` in Gmail, Unicode characters and trailing spaces. Registration may see two users while password reset sees one.

### Reporting

Explain the rule that should hold, the steps that break it and the loss in business terms. Without that, the finding looks like odd behaviour. On real targets use the smallest amount possible, and do not complete fraudulent orders without permission.

## Review questions

Self-check questions on the causes, limits and defences of this topic. Click one to see its answer.

<details>
<summary>Why do scanners miss business logic flaws?</summary>

There is no signature or error: every request is valid and the response is a normal `200`. Finding them needs knowledge of what should happen, to compare it with what does happen.

</details>

<details>
<summary>Each field is validated correctly. How can the order still be wrong?</summary>

The rule may only make sense across fields or requests. For example, the total must be positive and is checked, but a negative quantity of one product lowers the price of another. Validation has to cover the invariants of the whole operation, not only the format of each value.

</details>

<details>
<summary>How can a function that encrypts data break a system with a strong algorithm?</summary>

It may act as an encryption oracle: it encrypts data chosen by the user and shows the result, which is then accepted elsewhere, for example as a session cookie. The algorithm is not broken. The fault is using the same key for different purposes. Separate keys and authenticated encryption that includes the context prevent it.

</details>

<details>
<summary>How should a multi-step process be protected against skipped or repeated steps?</summary>

With a state machine on the server that lists the permitted transitions and checks the current state in each request. The final step must validate everything again, because the cart, price or permissions may have changed since the earlier checks. The transition must also be atomic, or a race condition can repeat it.

</details>

## References

- [Splitting the Email Atom: Exploiting Parsers to Bypass Access Controls](https://portswigger.net/research/splitting-the-email-atom)
