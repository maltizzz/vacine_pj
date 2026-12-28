# 15. Broken access control in APIs

The API does what a signed-in caller asks without checking that the caller may ask it. Changing an id in the address returns another user's record (BOLA / IDOR), an ordinary account calls an admin function (BFLA), or an extra field in the request body sets something the form never offered (mass assignment). Broken object level authorization is the first entry of the OWASP API Security Top 10.

## Types of risk

- Reading or changing another user's records by changing an id
- Ordinary accounts reaching admin or internal functions
- Setting protected fields (role, owner, price) through the request body
- Another website acting as the signed-in visitor because CORS allows every origin with credentials

## Root causes

- The query names the record but not who may see it
- Access is checked on the page that links to a function, not on the function
- The whole request body is copied into the record
- CORS configured with a wildcard or a reflected origin plus credentials

## Solutions

- Put the signed-in user into every query (owner = current user) or check ownership before returning
- Check the role on the route itself, with a decorator or middleware
- Name the fields a caller may set and ignore the rest
- List the origins that may call the API; never combine credentials with a wildcard
- Test with two accounts: what one creates, the other must not read

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Records fetched by an id from the request with no owner in the query (Django, SQLAlchemy, Mongoose, Sequelize, Prisma)
- Request body copied straight into a record
- Admin or internal routes with no decorator or middleware in front of the handler
- CORS that allows every origin together with credentials

## Sources

Added on 2026-12-28 from the test catalogue of the ARTEX penetration-testing platform, turned into checks a defender can run on their own folder and browser. The pages below are the standards and guides those tests refer to; each link was opened on that date. No figures are quoted.

- [ARTEX: autonomous penetration testing (the test catalogue these checks were derived from)](https://github.com/BaaRai/ARTEX)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
