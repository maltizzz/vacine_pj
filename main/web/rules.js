// vacine:ignore-file  (this file holds the patterns the scanner looks for)
// Generated from data/cases/rules.json by functions/tools/build_docs.py. Do not edit.
window.VACINE_RULES = {
 "cases": {
  "insecure-code": {
   "scope": "Source code",
   "absent": "No source files were found.",
   "clean": "No risky code patterns matched"
  },
  "supply-chain": {
   "scope": "Scripts",
   "absent": "",
   "clean": ""
  },
  "access-control": {
   "scope": "API code",
   "absent": "No Python or JavaScript/TypeScript files were found.",
   "clean": "No broken-access-control patterns matched"
  },
  "auth-tokens": {
   "scope": "Sign-in code",
   "absent": "No Python, JavaScript/TypeScript or HTML files were found.",
   "clean": "No weak token or sign-in patterns matched"
  },
  "ai-apps": {
   "scope": "AI application code",
   "absent": "No Python or JavaScript/TypeScript files were found.",
   "clean": "No risky AI-application patterns matched"
  },
  "cloud-containers": {
   "scope": "Container and cloud files",
   "absent": "No Dockerfile, Compose file, Kubernetes manifest or Terraform file was found.",
   "clean": "No container or cloud misconfiguration matched"
  },
  "debug-surfaces": {
   "scope": "Settings and build configuration",
   "absent": "No settings or source files were found.",
   "clean": "No debug mode, default password or leaked-internals pattern matched"
  }
 },
 "rules": [
  {
   "id": "py-ssrf",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Outbound request to an address taken from the request (SSRF)",
   "exts": [
    "py"
   ],
   "pattern": "(?:requests|httpx|aiohttp|urllib\\.request)\\.(?:get|post|put|patch|delete|head|request|urlopen)\\(\\s*(?:f[\\\"'][^\\\"'\\n]*\\{[^}\\n]*request\\.|request\\.(?:args|form|json|values|GET|POST|data|query_params|params)\\b)",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Resolve the address first and refuse private, loopback and metadata ranges; better, accept an id and look the address up in a list you control."
  },
  {
   "id": "js-ssrf",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Outbound request to an address taken from the request (SSRF)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "(?:\\bfetch|\\baxios(?:\\.(?:get|post|put|delete|request))?|\\bgot|\\bneedle|https?\\.get)\\(\\s*(?:req|request|ctx)\\.(?:query|body|params)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Resolve the address first and refuse private, loopback and metadata ranges; better, accept an id and look the address up in a list you control."
  },
  {
   "id": "py-path",
   "case": "insecure-code",
   "level": "yellow",
   "title": "File path built from request data (path traversal)",
   "exts": [
    "py"
   ],
   "pattern": "(?:\\bopen|send_file|send_from_directory|FileResponse|os\\.remove|os\\.unlink)\\([^)\\n]*request\\.(?:args|form|json|values|GET|POST|query_params)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Take only a file name, pass it through werkzeug's secure_filename (or pathlib's .name) and check the resolved path stays inside the folder."
  },
  {
   "id": "js-path",
   "case": "insecure-code",
   "level": "yellow",
   "title": "File path built from request data (path traversal)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "(?:readFile(?:Sync)?|createReadStream|writeFile(?:Sync)?|\\.sendFile|unlink(?:Sync)?|\\.download)\\([^)\\n]*(?:req|request|ctx)\\.(?:query|body|params)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Use path.basename on the name, join it to a fixed folder and check that path.resolve still starts with that folder."
  },
  {
   "id": "py-ssti",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Template built from a string that can contain input (template injection)",
   "exts": [
    "py"
   ],
   "pattern": "render_template_string\\(\\s*(?:f[\\\"']|[A-Za-z_][\\w.]*\\s*[,)+%]|[\\\"'][^\\\"'\\n]*[\\\"']\\s*(?:%|\\+|\\.format))|\\b(?:jinja2\\.)?Template\\(\\s*(?:f[\\\"']|request\\.)",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Keep templates in files and pass data as variables: render_template('page.html', name=name)."
  },
  {
   "id": "py-xxe",
   "case": "insecure-code",
   "level": "yellow",
   "title": "XML parser that follows external entities (XXE)",
   "exts": [
    "py"
   ],
   "pattern": "resolve_entities\\s*=\\s*True|\\bxml\\.sax\\.make_parser\\(|XMLParser\\([^)\\n]*(?:load_dtd\\s*=\\s*True|no_network\\s*=\\s*False)",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Parse untrusted XML with defusedxml, or switch entity resolution and DTD loading off."
  },
  {
   "id": "js-xxe",
   "case": "insecure-code",
   "level": "yellow",
   "title": "XML parser that follows external entities (XXE)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "\\bnoent\\s*:\\s*true",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Leave noent off: entity substitution lets a document read local files or call internal addresses."
  },
  {
   "id": "py-redirect",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Redirect to an address taken from the request (open redirect)",
   "exts": [
    "py"
   ],
   "pattern": "\\bredirect\\(\\s*request\\.(?:args|form|values|GET|POST|query_params)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Redirect only to paths of your own site, or to an entry of an allow-list."
  },
  {
   "id": "js-redirect",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Redirect to an address taken from the request (open redirect)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "html",
    "htm"
   ],
   "pattern": "\\.redirect\\(\\s*(?:req|request)\\.(?:query|body|params)\\b|\\blocation(?:\\.href)?\\s*=\\s*(?:new URLSearchParams\\([^)\\n]*\\)|\\w*[pP]arams)\\.get\\(",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Redirect only to paths of your own site, or to an entry of an allow-list."
  },
  {
   "id": "js-nosql",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Database query built directly from the request (NoSQL injection)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "\\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\\(\\s*(?:req|request|ctx)\\.(?:body|query)\\s*[,)]|\\$where\\s*:",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Build the filter field by field and cast each value to the type you expect, so {\"$gt\": \"\"} cannot stand in for a string."
  },
  {
   "id": "js-proto",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Request data merged into an object (prototype pollution)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "(?:_\\.(?:merge|defaultsDeep)|\\bdeepmerge|\\bmerge(?:Deep)?|\\$\\.extend)\\([^)\\n]*(?:req|request)\\.(?:body|query)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Copy the named fields you expect instead of merging the whole body; reject the keys __proto__, constructor and prototype."
  },
  {
   "id": "js-deser",
   "case": "insecure-code",
   "level": "yellow",
   "title": "Unsafe deserialisation",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "require\\(\\s*[\\\"']node-serialize[\\\"']\\s*\\)|\\bunserialize\\(\\s*(?:req|request)\\.",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Exchange JSON and validate it against a schema; never unserialize objects that carry functions."
  },
  {
   "id": "sc-pipe-shell",
   "case": "supply-chain",
   "level": "yellow",
   "title": "A script is downloaded and run in one step",
   "exts": [
    "sh",
    "bash",
    "zsh",
    "yml",
    "yaml"
   ],
   "names": "^(?:Dockerfile[\\w.\\-]*|Containerfile|Makefile|[\\w.\\-]+\\.dockerfile)$",
   "pattern": "(?:curl|wget)\\s[^\\n|;&]*\\|\\s*(?:sudo\\s+)?(?:ba|z)?sh\\b|(?:ba|z)?sh\\s+-c\\s+[\\\"']?\\$\\(\\s*(?:curl|wget)|(?:ba|z)?sh\\s+<\\(\\s*(?:curl|wget)",
   "flags": "",
   "reason": "Whatever that address serves at build time runs with your rights, and nobody reads it first.",
   "solution": "Download the file, check its SHA-256 against a value you recorded, read it, then run it."
  },
  {
   "id": "sc-encoded-loader",
   "case": "supply-chain",
   "level": "red",
   "title": "Encoded text is decoded and executed",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "sh",
    "bash",
    "zsh"
   ],
   "pattern": "(?:exec|eval)\\(\\s*(?:base64\\.b64decode|bytes\\.fromhex|zlib\\.decompress|codecs\\.decode|marshal\\.loads)\\(|eval\\(\\s*(?:atob|Buffer\\.from)\\(|new\\s+Function\\(\\s*atob\\(|base64\\s+(?:-d|-D|--decode)\\b[^\\n|]*\\|\\s*(?:ba|z)?sh\\b",
   "flags": "",
   "reason": "Hiding a payload behind base64 or hex is how install-time malware avoids being read.",
   "solution": "Find out where the line came from. Legitimate code has no reason to hide what it runs; if a dependency added it, remove the dependency and rotate your credentials."
  },
  {
   "id": "ac-mass-py",
   "case": "access-control",
   "level": "yellow",
   "title": "Request body copied straight into a record (mass assignment)",
   "exts": [
    "py"
   ],
   "pattern": "\\(\\s*\\*\\*\\s*request\\.(?:json|get_json\\(\\)|form|data|POST)\\b|\\.update\\(\\s*request\\.(?:json|get_json\\(\\)|form|data|POST)\\b|__dict__\\.update\\(",
   "flags": "",
   "reason": "A caller can add fields the form never shows, such as is_admin or owner_id.",
   "solution": "Name the fields a caller may set (a schema or serializer) and ignore everything else."
  },
  {
   "id": "ac-mass-js",
   "case": "access-control",
   "level": "yellow",
   "title": "Request body copied straight into a record (mass assignment)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "Object\\.assign\\(\\s*[\\w.]+\\s*,\\s*(?:req|request|ctx\\.request)\\.body\\s*\\)|\\.(?:create|update|findByIdAndUpdate|findOneAndUpdate|updateOne|insertOne)\\(\\s*(?:[\\w.]+\\s*,\\s*)?(?:req|request|ctx\\.request)\\.body\\s*[,)]|\\{\\s*\\.\\.\\.(?:req|request)\\.body\\s*\\}",
   "flags": "",
   "reason": "A caller can add fields the form never shows, such as isAdmin or ownerId.",
   "solution": "Pick the fields a caller may set and ignore everything else."
  },
  {
   "id": "ac-object-py",
   "case": "access-control",
   "level": "yellow",
   "title": "Record fetched by an id from the request, with no owner in the query",
   "exts": [
    "py"
   ],
   "pattern": "\\.objects\\.get\\(\\s*(?:pk|id)\\s*=\\s*[^,)\\n]+\\)|\\.query\\.get\\(\\s*\\w*id\\w*\\s*\\)|get_object_or_404\\(\\s*\\w+\\s*,\\s*(?:pk|id)\\s*=\\s*[^,)\\n]+\\)",
   "flags": "",
   "reason": "If nothing else checks who is asking, changing the number in the address returns someone else's record (BOLA / IDOR).",
   "solution": "Filter by the signed-in user as well (owner=request.user), or check ownership before returning the record."
  },
  {
   "id": "ac-object-js",
   "case": "access-control",
   "level": "yellow",
   "title": "Record fetched by an id from the request, with no owner in the query",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "\\.(?:findById|findByPk|findUnique)\\(\\s*(?:\\{\\s*where\\s*:\\s*\\{\\s*id\\s*:\\s*)?(?:Number\\(|parseInt\\()?(?:req|request|ctx)\\.(?:params|query|body)\\.\\w+",
   "flags": "",
   "reason": "If nothing else checks who is asking, changing the number in the address returns someone else's record (BOLA / IDOR).",
   "solution": "Add the signed-in user to the query (findOne({ _id, owner: req.user.id })), or check ownership before returning the record."
  },
  {
   "id": "ac-admin-py",
   "case": "access-control",
   "level": "yellow",
   "title": "Admin route with no access check in front of it",
   "exts": [
    "py"
   ],
   "pattern": "@\\w+\\.(?:route|get|post|put|patch|delete)\\(\\s*[\\\"'][^\\\"'\\n]*\\b(?:admin|internal)\\b[^\\\"'\\n]*[\\\"'][^\\n]*\\n(?!\\s*@)",
   "flags": "",
   "reason": "The route is declared with no further decorator, so any caller who knows the address reaches it unless the function checks.",
   "solution": "Put the sign-in and role check on the route itself (a decorator), not only on the page that links to it."
  },
  {
   "id": "ac-admin-js",
   "case": "access-control",
   "level": "yellow",
   "title": "Admin route with no access check in front of it",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "\\.(?:get|post|put|patch|delete|all)\\(\\s*[\\\"'`]/[^\\\"'`\\n]*\\b(?:admin|internal)\\b[^\\\"'`\\n]*[\\\"'`]\\s*,\\s*(?:async\\s*)?(?:\\(|function\\b)",
   "flags": "",
   "reason": "The handler follows the path directly, with no middleware in between, so any caller who knows the address reaches it unless the handler checks.",
   "solution": "Put the sign-in and role check in front of the handler as middleware, not only on the page that links to it."
  },
  {
   "id": "ac-cors-py",
   "case": "access-control",
   "level": "yellow",
   "title": "Any website may call this API with the visitor's cookies (CORS)",
   "exts": [
    "py"
   ],
   "pattern": "CORS\\([^)\\n]*supports_credentials\\s*=\\s*True(?![^)\\n]*origins)|allow_origins\\s*=\\s*\\[\\s*[\\\"']\\*[\\\"']\\s*\\][^)]{0,200}allow_credentials\\s*=\\s*True|CORS_ALLOW_ALL_ORIGINS\\s*=\\s*True|CORS_ORIGIN_ALLOW_ALL\\s*=\\s*True",
   "flags": "",
   "reason": "With credentials allowed for every origin, a page on another site can act as the signed-in visitor.",
   "solution": "List the origins that may call the API; never combine credentials with a wildcard or a reflected origin."
  },
  {
   "id": "ac-cors-js",
   "case": "access-control",
   "level": "yellow",
   "title": "Any website may call this API with the visitor's cookies (CORS)",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "origin\\s*:\\s*true\\s*,[^}\\n]*credentials\\s*:\\s*true|credentials\\s*:\\s*true\\s*,[^}\\n]*origin\\s*:\\s*(?:true|[\\\"']\\*[\\\"'])|Access-Control-Allow-Origin[\\\"']\\s*,\\s*(?:req|request)\\.headers\\.origin",
   "flags": "",
   "reason": "With credentials allowed for every origin, a page on another site can act as the signed-in visitor.",
   "solution": "List the origins that may call the API; never combine credentials with a wildcard or a reflected origin."
  },
  {
   "id": "jwt-none",
   "case": "auth-tokens",
   "level": "red",
   "title": "Tokens are accepted without a signature (alg: none)",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "algorithms?\\s*[=:]\\s*\\[?[^\\]\\n]*[\\\"']none[\\\"']",
   "flags": "i",
   "reason": "With 'none' allowed, anyone can write their own token and name any user in it.",
   "solution": "List only the algorithm you sign with, for example algorithms=['RS256']."
  },
  {
   "id": "jwt-noverify",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "Token contents are read without checking the signature",
   "exts": [
    "py"
   ],
   "pattern": "verify_signature[\\\"']?\\s*:\\s*False|jwt\\.decode\\([^)\\n]*verify\\s*=\\s*False|\\.get_unverified_(?:claims|header)\\(",
   "flags": "",
   "reason": "Fine for picking the key by its id; a hole if the unverified fields decide anything.",
   "solution": "Verify first; read unverified fields only to choose the key, never to decide who the caller is."
  },
  {
   "id": "jwt-decode-js",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "Token contents are read with decode() instead of verify()",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "requires": "jsonwebtoken",
   "pattern": "\\bjwt\\.decode\\(",
   "flags": "",
   "reason": "decode() does not check the signature, so the contents are whatever the sender wrote.",
   "solution": "Use jwt.verify with the key and an explicit algorithms list wherever the result decides access."
  },
  {
   "id": "jwt-weak-secret",
   "case": "auth-tokens",
   "level": "red",
   "title": "Tokens are signed with a guessable secret",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "jwt\\.(?:encode|sign|decode|verify)\\([^)\\n]*,\\s*[\\\"'](?:secret|changeme|change_me|password|key|test|jwt[_-]?secret|your[_-]?secret[\\w-]*|mysecret|supersecret|s3cr3t|123456)[\\\"']|\\b(?:JWT_SECRET(?:_KEY)?|jwtSecret|SECRET_KEY|TOKEN_SECRET)\\b[\\\"']?\\s*[:=]\\s*[\\\"'](?:secret|changeme|change_me|password|key|test|jwt[_-]?secret|your[_-]?secret[\\w-]*|mysecret|supersecret|s3cr3t|123456)[\\\"']",
   "flags": "i",
   "reason": "A dictionary word as the signing secret can be found by trying a word list against one captured token.",
   "solution": "Generate a long random secret (32 bytes or more), keep it out of the code, or sign with a private key."
  },
  {
   "id": "jwt-noexp",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "Expired tokens are accepted",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "ignoreExpiration\\s*:\\s*true|verify_exp[\\\"']?\\s*:\\s*False",
   "flags": "",
   "reason": "A token that never stops working is as good as a password once it leaks.",
   "solution": "Let the library enforce exp, and issue short-lived tokens with a refresh step."
  },
  {
   "id": "oauth-implicit",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "OAuth implicit flow: the token comes back in the address",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "html",
    "htm"
   ],
   "pattern": "response_type[\\\"']?\\s*[:=]\\s*[\\\"']?(?:id_token\\s+)?token\\b",
   "flags": "",
   "reason": "Tokens in the address end up in browser history, logs and the Referer header.",
   "solution": "Use the authorization-code flow with PKCE and a state value."
  },
  {
   "id": "token-localstorage",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "Sign-in token kept in localStorage",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "html",
    "htm"
   ],
   "pattern": "localStorage\\.setItem\\(\\s*[\\\"'][^\\\"'\\n]*(?:token|jwt|auth|session)[^\\\"'\\n]*[\\\"']",
   "flags": "i",
   "reason": "Every script on the page, including any injected one, can read localStorage.",
   "solution": "Keep session tokens in a cookie marked HttpOnly, Secure and SameSite, which page scripts cannot read."
  },
  {
   "id": "cookie-flags",
   "case": "auth-tokens",
   "level": "yellow",
   "title": "Session cookie that scripts can read or that travels without HTTPS",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "SESSION_COOKIE_(?:SECURE|HTTPONLY)\\s*=\\s*False|set_cookie\\([^)\\n]*httponly\\s*=\\s*False|httpOnly\\s*:\\s*false",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Set HttpOnly, Secure and SameSite on every cookie that carries a session."
  },
  {
   "id": "ai-output-html",
   "case": "ai-apps",
   "level": "yellow",
   "title": "Model output is turned into HTML in a file that calls a model",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "html",
    "htm"
   ],
   "requires": "openai|anthropic|@ai-sdk|langchain|llama|chat/completions|v1/messages|generativeai|ollama|mistralai|litellm",
   "pattern": "\\.innerHTML\\s*\\+?=(?!=)|dangerouslySetInnerHTML|\\bmarked(?:\\.parse)?\\(|\\.render\\(\\s*(?:answer|reply|completion|message|response|content)\\b",
   "flags": "",
   "reason": "An answer steered by a poisoned document can carry a Markdown image whose address sends your data to another server, or a script.",
   "solution": "Sanitise the rendered HTML (DOMPurify) and block images and links to other sites, or show the answer as text."
  },
  {
   "id": "ai-tool-exec",
   "case": "ai-apps",
   "level": "yellow",
   "title": "Arguments chosen by the model reach a shell or eval",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "requires": "openai|anthropic|@ai-sdk|langchain|llama|chat/completions|v1/messages|generativeai|ollama|mistralai|litellm",
   "pattern": "(?:subprocess\\.\\w+|os\\.system|os\\.popen|\\bexec(?:Sync)?|\\beval)\\([^)\\n]*(?:tool_call|toolCall|tool_input|function_call|arguments|tool_args|toolArgs)",
   "flags": "",
   "reason": "Whoever can put text in front of the model (a web page, a document, a ticket) can then choose the command.",
   "solution": "Give the model narrow tools with typed arguments; run commands from an allow-list with an argument array, and ask the user before anything that changes state."
  },
  {
   "id": "ai-system-prompt",
   "case": "ai-apps",
   "level": "yellow",
   "title": "System prompt assembled from variables",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "[\\\"']?role[\\\"']?\\s*:\\s*[\\\"']system[\\\"']\\s*,\\s*[\\\"']?content[\\\"']?\\s*:\\s*(?:f[\\\"'][^\\\"'\\n]*\\{|`[^`\\n]*\\$\\{|[^,}\\n]*\\+)",
   "flags": "",
   "reason": "If one of those variables holds text someone else wrote, that text speaks with the authority of the system prompt (prompt injection).",
   "solution": "Keep the system prompt fixed. Pass retrieved or user-written text as data in a later message, marked as untrusted, and never give it authority."
  },
  {
   "id": "ai-mcp-open",
   "case": "ai-apps",
   "level": "yellow",
   "title": "MCP or tool server listens on every network interface",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "requires": "fastmcp|modelcontextprotocol|mcp\\.server|McpServer",
   "pattern": "[\\\"']0\\.0\\.0\\.0[\\\"']",
   "flags": "",
   "reason": "Anyone on the same network can list and call its tools unless every request is authenticated.",
   "solution": "Bind to 127.0.0.1, or require a token on every request and check the Origin header."
  },
  {
   "id": "ai-key-public",
   "case": "ai-apps",
   "level": "red",
   "title": "Model API key is built into the page that visitors download",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte",
    "html",
    "htm",
    "env"
   ],
   "names": "^\\.env[\\w.\\-]*$",
   "pattern": "\\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_)\\w*(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|MISTRAL|GROQ|COHERE|LLM)\\w*(?:KEY|TOKEN|SECRET)\\b",
   "flags": "",
   "reason": "Variables with these prefixes are copied into the JavaScript bundle, so every visitor can read the key and spend on it.",
   "solution": "Call the model from your server and keep the key there; the browser should talk to your own endpoint."
  },
  {
   "id": "ai-browser-client",
   "case": "ai-apps",
   "level": "yellow",
   "title": "Model client is allowed to run in the browser",
   "exts": [
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "dangerouslyAllowBrowser\\s*:\\s*true",
   "flags": "",
   "reason": "The key the client is created with is visible to whoever opens the page.",
   "solution": "Unless each visitor brings their own key, move the call to your server."
  },
  {
   "id": "dk-root",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Container image runs as root",
   "exts": [],
   "names": "^(?:Dockerfile[\\w.\\-]*|Containerfile|[\\w.\\-]+\\.dockerfile)$",
   "unless": "^USER\\s+(?!root\\b|0\\b)\\S",
   "once": true,
   "pattern": "^FROM\\s+\\S+",
   "flags": "i",
   "reason": "No USER line switches away from root, so a flaw in the app is a flaw with root rights inside the container.",
   "solution": "Add a USER line with an unprivileged account after the build steps."
  },
  {
   "id": "dk-unpinned",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Base image is not pinned to a version",
   "exts": [],
   "names": "^(?:Dockerfile[\\w.\\-]*|Containerfile|[\\w.\\-]+\\.dockerfile)$",
   "pattern": "^FROM\\s+(?:--platform=\\S+\\s+)?(?!scratch\\b)[^\\s:@]+(?::latest)?(?:\\s+AS\\s+\\S+)?\\s*$",
   "flags": "i",
   "reason": "'latest' is whatever the registry serves on the day of the build.",
   "solution": "Pin a version tag, or better a digest (image@sha256:…), and update it deliberately."
  },
  {
   "id": "dk-secret",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Secret written into the image",
   "exts": [],
   "names": "^(?:Dockerfile[\\w.\\-]*|Containerfile|[\\w.\\-]+\\.dockerfile)$",
   "pattern": "^(?:ENV|ARG)\\s+\\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\\w*[=\\s]+(?![\\\"']?\\$)[\\\"']?[^\\s\\\"']{6,}",
   "flags": "i",
   "reason": "ENV and ARG values stay readable in the image history for everyone who can pull it.",
   "solution": "Pass secrets at run time (environment, secret mounts) or with BuildKit's --mount=type=secret."
  },
  {
   "id": "dk-add-url",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Dockerfile downloads with ADD",
   "exts": [],
   "names": "^(?:Dockerfile[\\w.\\-]*|Containerfile|[\\w.\\-]+\\.dockerfile)$",
   "pattern": "^ADD\\s+(?:--\\S+\\s+)*https?://",
   "flags": "i",
   "reason": "The file is fetched at build time with no check that it is the one you reviewed.",
   "solution": "Download with a pinned checksum (ADD --checksum=sha256:…, or curl plus sha256sum)."
  },
  {
   "id": "ct-privileged",
   "case": "cloud-containers",
   "level": "red",
   "title": "Container with full access to the host (privileged)",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*(?:services|apiVersion)\\s*:",
   "pattern": "^\\s*privileged\\s*:\\s*true\\b",
   "flags": "",
   "reason": "A privileged container can load kernel modules and reach every device: breaking out to the host is trivial.",
   "solution": "Remove privileged and grant only the single capability the workload needs."
  },
  {
   "id": "ct-docker-sock",
   "case": "cloud-containers",
   "level": "red",
   "title": "Docker socket handed to a container",
   "exts": [
    "yml",
    "yaml",
    "sh",
    "bash"
   ],
   "pattern": "/var/run/docker\\.sock",
   "flags": "",
   "reason": "Whoever controls that container can start new containers on the host with any mount: it is root on the machine.",
   "solution": "Do not mount the socket; if a tool needs it, put a filtering socket proxy in between."
  },
  {
   "id": "ct-host-ns",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Container shares the host's network or processes",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*(?:services|apiVersion)\\s*:",
   "pattern": "^\\s*network_mode\\s*:\\s*[\\\"']?host\\b|^\\s*(?:hostNetwork|hostPID|hostIPC)\\s*:\\s*true\\b|^\\s*pid\\s*:\\s*[\\\"']?host\\b",
   "flags": "",
   "reason": "The container can reach services that listen only on the host, or see and signal its processes.",
   "solution": "Use the default isolated namespaces and publish only the ports you need."
  },
  {
   "id": "ct-db-port",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Database or cache port published on every interface",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*services\\s*:",
   "pattern": "^\\s*-\\s*[\\\"']?(?:0\\.0\\.0\\.0:)?(?:5432|3306|6379|27017|9200|11211|5984|2375|9042):\\d+",
   "flags": "",
   "reason": "A bare \"5432:5432\" listens on all interfaces, so the database is reachable from the network the machine is on.",
   "solution": "Bind it to 127.0.0.1 (\"127.0.0.1:5432:5432\") or drop the mapping and let the other services reach it over the Compose network."
  },
  {
   "id": "k8s-escalation",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Pod may run as root or gain privileges",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*apiVersion\\s*:[\\s\\S]*^\\s*kind\\s*:|^\\s*kind\\s*:[\\s\\S]*^\\s*apiVersion\\s*:",
   "pattern": "allowPrivilegeEscalation\\s*:\\s*true\\b|runAsUser\\s*:\\s*0\\b|runAsNonRoot\\s*:\\s*false\\b|\\badd\\s*:\\s*\\[[^\\]\\n]*(?:SYS_ADMIN|NET_ADMIN|ALL)|\\badd\\s*:\\s*\\n\\s*-\\s*[\\\"']?(?:SYS_ADMIN|NET_ADMIN|ALL)\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Follow the 'restricted' Pod Security Standard: runAsNonRoot: true, allowPrivilegeEscalation: false, drop ALL capabilities."
  },
  {
   "id": "k8s-hostpath",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Pod mounts a folder of the node (hostPath)",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*apiVersion\\s*:[\\s\\S]*^\\s*kind\\s*:|^\\s*kind\\s*:[\\s\\S]*^\\s*apiVersion\\s*:",
   "pattern": "^\\s*hostPath\\s*:",
   "flags": "",
   "reason": "A writable host path is a way from the pod onto the node.",
   "solution": "Use a volume type that does not expose the node's file system (emptyDir, a persistent volume claim)."
  },
  {
   "id": "k8s-rbac-wild",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Role that allows every action (wildcard RBAC)",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*apiVersion\\s*:[\\s\\S]*^\\s*kind\\s*:|^\\s*kind\\s*:[\\s\\S]*^\\s*apiVersion\\s*:",
   "pattern": "\\bverbs\\s*:\\s*\\[\\s*[\\\"']\\*[\\\"']\\s*\\]|\\bverbs\\s*:\\s*\\n\\s*-\\s*[\\\"']\\*[\\\"']",
   "flags": "",
   "reason": "A stolen service-account token then does whatever the role's resources allow, including reading Secrets.",
   "solution": "List the verbs and resources the workload uses."
  },
  {
   "id": "k8s-cluster-admin",
   "case": "cloud-containers",
   "level": "red",
   "title": "A workload or user is bound to cluster-admin",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*apiVersion\\s*:[\\s\\S]*^\\s*kind\\s*:|^\\s*kind\\s*:[\\s\\S]*^\\s*apiVersion\\s*:",
   "pattern": "roleRef\\s*:[\\s\\S]{0,160}?name\\s*:\\s*[\\\"']?cluster-admin\\b",
   "flags": "",
   "reason": "cluster-admin can read every Secret and run anything on every node.",
   "solution": "Bind a role that names only the resources and verbs that are needed."
  },
  {
   "id": "k8s-env-secret",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Secret written as plain text in a manifest",
   "exts": [
    "yml",
    "yaml"
   ],
   "requires": "^\\s*apiVersion\\s*:[\\s\\S]*^\\s*kind\\s*:|^\\s*kind\\s*:[\\s\\S]*^\\s*apiVersion\\s*:",
   "pattern": "name\\s*:\\s*[\\\"']?\\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\\w*[\\\"']?\\s*\\n\\s*value\\s*:\\s*[\\\"']?(?!\\$)[^\\s\\\"']{6,}",
   "flags": "i",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Reference a Secret (valueFrom.secretKeyRef) and keep the Secret itself out of the repository."
  },
  {
   "id": "tf-open-admin",
   "case": "cloud-containers",
   "level": "red",
   "title": "Admin port open to the whole internet",
   "exts": [
    "tf"
   ],
   "pattern": "ingress\\s*\\{[^}]*?from_port\\s*=\\s*(?:22|3389|0)\\b[^}]*?cidr_blocks\\s*=\\s*\\[\\s*\\\"0\\.0\\.0\\.0/0\\\"|ingress\\s*\\{[^}]*?cidr_blocks\\s*=\\s*\\[\\s*\\\"0\\.0\\.0\\.0/0\\\"[^}]*?from_port\\s*=\\s*(?:22|3389|0)\\b",
   "flags": "",
   "reason": "SSH or remote desktop reachable from 0.0.0.0/0 is found by scanners within minutes.",
   "solution": "Limit the rule to your own addresses, or reach the machines through a bastion or a session manager."
  },
  {
   "id": "tf-imdsv1",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Instance metadata service v1 is allowed",
   "exts": [
    "tf"
   ],
   "pattern": "http_tokens\\s*=\\s*\\\"optional\\\"",
   "flags": "",
   "reason": "With v1, a single server-side request forgery in the app is enough to read the instance's cloud credentials.",
   "solution": "Set http_tokens = \"required\" (IMDSv2)."
  },
  {
   "id": "tf-public-bucket",
   "case": "cloud-containers",
   "level": "yellow",
   "title": "Storage bucket open to everyone",
   "exts": [
    "tf"
   ],
   "pattern": "\\bacl\\s*=\\s*\\\"public-read(?:-write)?\\\"|block_public_(?:acls|policy)\\s*=\\s*false",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Keep buckets private and serve public files through a CDN or signed URLs."
  },
  {
   "id": "dbg-debug",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "Debug mode is switched on in settings",
   "exts": [
    "py",
    "env"
   ],
   "names": "^\\.env[\\w.\\-]*$",
   "pattern": "^\\s*DEBUG\\s*=\\s*True\\b|^\\s*(?:FLASK_DEBUG|APP_DEBUG)\\s*=\\s*(?:1|true)\\b",
   "flags": "i",
   "reason": "Debug pages show source code, settings and an interactive console to whoever triggers an error.",
   "solution": "Read the flag from the environment and default it to off."
  },
  {
   "id": "dbg-hosts",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "The app answers for any host name",
   "exts": [
    "py"
   ],
   "pattern": "ALLOWED_HOSTS\\s*=\\s*\\[\\s*[\\\"']\\*[\\\"']",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "List the host names the site is served under."
  },
  {
   "id": "dbg-graphql",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "GraphQL introspection or playground is switched on",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "\\bintrospection\\s*:\\s*true\\b|\\bplayground\\s*:\\s*true\\b|\\bgraphiql\\s*[:=]\\s*[Tt]rue\\b",
   "flags": "",
   "reason": "Pattern match only; whether it is exploitable depends on where the value comes from.",
   "solution": "Switch both off outside development, so the full schema is not handed to every caller."
  },
  {
   "id": "dbg-sourcemap",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "Source maps are published with the production build",
   "exts": [],
   "names": "^(?:vite|webpack|next|nuxt|rollup|vue)\\.config\\.[cm]?[jt]s$",
   "pattern": "productionBrowserSourceMaps\\s*:\\s*true|\\bsourcemap\\s*:\\s*(?:true|[\\\"']inline[\\\"'])|devtool\\s*:\\s*[\\\"'](?!hidden|nosources)[\\w-]*source-map[\\\"']|productionSourceMap\\s*:\\s*true",
   "flags": "",
   "reason": "A source map gives back the original source, with comments, internal addresses and anything else left in it.",
   "solution": "Build without public source maps, or upload them to your error tracker and keep them off the site ('hidden')."
  },
  {
   "id": "dbg-actuator",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "Management endpoints are exposed to the web",
   "exts": [
    "yml",
    "yaml",
    "properties"
   ],
   "pattern": "management\\.endpoints\\.web\\.exposure\\.include\\s*[=:]\\s*[\\\"']?\\*|exposure\\s*:\\s*\\n\\s*include\\s*:\\s*[\\\"']?\\*",
   "flags": "",
   "reason": "Endpoints such as env and heapdump return configuration and memory, credentials included.",
   "solution": "Expose only health and info, and put the rest behind authentication."
  },
  {
   "id": "dbg-default-pass",
   "case": "debug-surfaces",
   "level": "red",
   "title": "Default password in configuration",
   "exts": [
    "yml",
    "yaml",
    "properties",
    "ini",
    "conf",
    "env",
    "toml"
   ],
   "names": "^\\.env[\\w.\\-]*$",
   "pattern": "^\\s*-?\\s*(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MARIADB_ROOT_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD|GF_SECURITY_ADMIN_PASSWORD|RABBITMQ_DEFAULT_PASS|ELASTIC_PASSWORD|MINIO_ROOT_PASSWORD|ADMIN_PASSWORD|DB_PASSWORD)\\s*[:=]\\s*[\\\"']?(?:admin|password|postgres|root|changeme|change_me|secret|123456|12345678|example|test|minioadmin|guest|pass)[\\\"']?\\s*$",
   "flags": "i",
   "reason": "Default pairs are the first thing tried against any reachable service, and they are reused across environments.",
   "solution": "Generate a password, keep it in an ignored .env file or a secret store, and reference it from the configuration."
  },
  {
   "id": "dbg-stack",
   "case": "debug-surfaces",
   "level": "yellow",
   "title": "Error details are returned to the caller",
   "exts": [
    "py",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "vue",
    "svelte"
   ],
   "pattern": "return\\s+(?:str\\(e(?:xc|rr)?\\)|traceback\\.format_exc\\(\\))|jsonify\\([^)\\n]*(?:str\\(e(?:xc|rr)?\\)|traceback\\.format_exc)|\\.(?:send|json)\\([^)\\n]*\\b(?:err|error|e)\\.stack\\b",
   "flags": "",
   "reason": "Stack traces and database errors tell an attacker the paths, queries and versions behind the page.",
   "solution": "Log the detail on the server and return a short message with a reference id."
  }
 ]
};
