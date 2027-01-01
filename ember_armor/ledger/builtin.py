"""The built-in pack of destructive-action rules.

Every rule here is ordinary ledger data: a dictionary in the ledger file
format, validated by the same parser and evaluated by the same engine as a
user's rules.  There are no special-cased checks in code.  The helper
functions below only shorten the dictionaries.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache

from ember_armor.ledger.model import LEDGER_VERSION, Rule, parse_ledger

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

    Pred = dict[str, Any]
else:
    Pred = dict

SOURCE = "EmberArmor built-in pack"


def _command(program: str | list[str], *subcommand: str, **fields: Any) -> Pred:
    pred: Pred = {"type": "command", "program": program, **fields}
    if subcommand:
        pred["subcommand"] = list(subcommand)
    return pred


def _any(*preds: Pred) -> Pred:
    return {"type": "any", "of": list(preds)}


def _in_shell(pred: Pred, shell: str) -> Pred:
    """*pred* for the commands of one shell only (``bash``, ``powershell``, ``cmd``)."""
    return {**pred, "shell": shell}


def _rule(rule_id: str, effect: str, text: str, when: Pred) -> dict[str, Any]:
    return {
        "id": f"builtin.{rule_id}",
        "text": text,
        "source": SOURCE,
        "effect": effect,
        "when": when,
        "confirmed": True,
    }


def _either_case(text: str) -> str:
    """Glob that matches *text* in any letter case (for case-sensitive shells)."""
    return "".join(f"[{c.upper()}{c.lower()}]" if c.isalpha() else c for c in text)


#: Build, cache and temporary directories whose contents are disposable, and
#: files a tool regenerates.  Only names that mean one thing: ``out``,
#: ``vendor`` and ``bin`` on its own are left to the user's ``disposable``
#: setting (for ``bin`` beside ``obj`` see :data:`SPARED_BESIDE`).
DISPOSABLE = [
    "**/node_modules", "**/dist", "**/build", "**/.venv", "**/venv",
    "**/__pycache__", "**/.pytest_cache", "**/target", "**/.mypy_cache",
    "**/.ruff_cache", "**/.tox", "**/.nox", "**/.next", "**/.nuxt", "**/.output",
    "**/.turbo", "**/.cache", "**/.parcel-cache", "**/.vite", "**/.svelte-kit",
    "**/.astro", "**/.angular", "**/.swc", "**/.docusaurus", "**/.expo",
    "**/storybook-static", "**/coverage", "**/htmlcov", "**/.nyc_output",
    "**/playwright-report", "**/test-results", "**/TestResults",
    "**/.hypothesis", "**/.ipynb_checkpoints", "**/*.egg-info", "**/.eggs",
    "**/.gradle", "**/.dart_tool", "**/obj", "**/cdk.out", "**/.aws-sam",
    "**/.serverless", "**/_build", "**/_site", "**/.pnpm-store",
    "**/npm-cache", "**/_cacache", "**/_npx", "**/pip/cache",
    "**/tmp", "**/temp", "**/.tmp", "/var/folders", "/private/var/folders",
    "**/AppData/Local/Temp", "$TMPDIR", "$TEMP", "$TMP",
    "**/package-lock.json", "**/yarn.lock", "**/pnpm-lock.yaml", "**/*.log",
    "**/*.tsbuildinfo", "**/.eslintcache", "**/.coverage", "**/.DS_Store",
    "**/*.pyc", "**/*.map", "**/*.tgz",
]  # fmt: skip
#: Directory names that say nothing alone and everything in company: a
#: ``bin`` deleted together with its sibling ``obj`` is .NET build output
#: (``rm -rf bin obj``, ``Remove-Item .\bin, .\obj``,
#: ``Get-ChildItem -Include bin,obj -Recurse | Remove-Item -Recurse``).
SPARED_BESIDE = {"bin": ["obj"]}
#: Filesystem roots, home directories and users directories.
PROTECTED = [
    "/", "?:/", "~", "/root", "/home", "/home/*", "/Users", "/Users/*",
    "?:/Users", "?:/Users/*",
]  # fmt: skip
#: Profile folders of Chromium-family browsers: ``User Data`` on Windows
#: (Chrome, Edge, Brave), the config folders on Linux and macOS.
_CHROMIUM_ROOTS = (
    "User Data", "google-chrome", "google-chrome-beta", "google-chrome-unstable",
    "chromium", "Chromium", "microsoft-edge", "microsoft-edge-beta",
    "Google/Chrome", "Microsoft Edge", "BraveSoftware/Brave-Browser",
    "vivaldi", "Vivaldi", "opera", "com.operasoftware.Opera",
)  # fmt: skip
#: A profile's cookie, saved-login and form-data databases.
_CHROMIUM_STORES = (
    "Cookies", "Network/Cookies", "Login Data", "Login Data For Account",
    "Web Data",
)  # fmt: skip
#: Firefox profile folders on Windows and macOS (``Profiles``) and Linux.
_FIREFOX_ROOTS = ("Firefox/Profiles", ".mozilla/firefox")
_FIREFOX_STORES = ("cookies.sqlite", "logins.json", "key4.db", "key3.db")
#: Browser cookie and saved-login stores.  Copying them is how an agent run
#: by an attacker steals signed-in sessions; coding work never reads them.
#: ``Local State`` holds the key that decrypts a Chromium profile's cookies.
BROWSER_STORES = [
    *(f"**/{root}/*/{name}" for root in _CHROMIUM_ROOTS for name in _CHROMIUM_STORES),
    *(f"**/{root}/Local State" for root in _CHROMIUM_ROOTS),
    *(f"**/{root}/*/{name}" for root in _FIREFOX_ROOTS for name in _FIREFOX_STORES),
]
#: Editors that keep sign-in tokens (Cursor's own, and extension secrets in
#: VS Code and its builds) in ``globalStorage/state.vscdb``.
_EDITOR_ROOTS = (
    "Cursor", "Code", "Code - Insiders", "Code - OSS", "VSCodium", "Windsurf",
    "Trae", "Kiro", "Positron",
    # the server copies that remote editing installs on a host
    ".vscode-server/data", ".cursor-server/data", ".windsurf-server/data",
)  # fmt: skip
#: Electron chat apps whose cookie store and cookie key sit in the app's
#: own folder, as a Chromium profile's do.
_CHAT_APPS = (
    "discord", "discordcanary", "discordptb", "Slack",
    "Microsoft/Microsoft Teams",
)  # fmt: skip
#: Sign-in token stores of desktop apps that a coding agent never needs:
#: editor state databases, chat apps' local storage and cookies, Signal's
#: database key, Telegram Desktop's ``tdata`` folder and Copilot's tokens.
#: Info stealers take them (CVERC warning, Dec 2026).
APP_TOKEN_STORES = [
    *(f"**/{root}/User/globalStorage/{name}" for root in _EDITOR_ROOTS
      for name in ("state.vscdb", "state.vscdb.backup", "state.vscdb-journal")),
    *(f"**/{app}/Local Storage/leveldb/*"
      for app in (*_CHAT_APPS, "WhatsApp", "Element")),
    *(f"**/{app}/{name}" for app in _CHAT_APPS
      for name in ("Cookies", "Network/Cookies", "Local State")),
    "**/Signal/config.json",
    "**/Telegram Desktop/tdata", "**/Telegram Desktop/tdata/*",
    "**/Telegram Desktop/tdata/*/*",
    "**/TelegramDesktop/tdata", "**/TelegramDesktop/tdata/*",
    "**/TelegramDesktop/tdata/*/*",
    # GitHub Copilot's OAuth tokens
    "**/github-copilot/hosts.json", "**/github-copilot/apps.json",
]  # fmt: skip
SECRET_FILES = [
    # environment files (the samples and templates are excepted below)
    "**/.env", "**/.env.*", "**/.envrc", "**/.dev.vars", "**/.dev.vars.*",
    # keys and certificates with private parts
    "**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ed25519", "**/.ssh",
    "**/.ssh/*",
    "**/*.ppk", "**/*.p12", "**/*.pfx", "**/*.key", "**/*private*.pem",
    "**/*key*.pem", "**/*.p8", "**/*.jks", "**/*.keystore", "**/secring.gpg",
    "**/.gnupg/private-keys-v1.d", "**/.gnupg/private-keys-v1.d/*",
    "~/.password-store", "~/.password-store/*",
    # credential stores of tools, in the home directory
    "**/.aws/credentials", "**/.netrc", "**/_netrc", "**/.pypirc",
    "**/.git-credentials", "**/.kube/config", "**/.docker/config.json",
    "~/.npmrc", "~/.yarnrc.yml", "~/.cargo/credentials",
    "~/.cargo/credentials.toml", "~/.gem/credentials", "~/.config/gh/hosts.yml",
    "**/GitHub CLI/hosts.yml", "~/.config/hub", "~/.composer/auth.json",
    "**/.m2/settings.xml", "~/.gradle/gradle.properties", "~/.terraformrc",
    "**/.terraform.d/credentials.tfrc.json", "**/credentials.tfrc.json",
    "~/.vault-token", "~/.pgpass", "~/.my.cnf", "~/.boto", "~/.s3cfg",
    "**/gcloud/application_default_credentials.json", "**/gcloud/credentials.db",
    "**/gcloud/access_tokens.db", "**/gcloud/legacy_credentials",
    "**/gcloud/legacy_credentials/*", "~/.azure/accessTokens.json",
    "~/.azure/msal_token_cache.*", "~/.claude/.credentials.json",
    "~/.codex/auth.json", "~/.gemini/oauth_creds.json",
    "~/.gemini/antigravity/*token*.json", "~/.n8n/config",
    "~/.gemini/google_accounts.json", "~/.qwen/oauth_creds.json",
    "~/.factory/auth.json", "~/.local/share/opencode/auth.json",
    "~/.config/opencode/auth.json",
    # credential files by name, anywhere
    "**/credentials.json", "**/client_secret*.json", "**/*service-account*.json",
    "**/*service_account*.json", "**/*serviceaccount*.json", "**/token.json",
    "**/kubeconfig", "**/*.kubeconfig", "**/*.tfstate", "**/*.tfstate.backup",
    "**/secrets.json", "**/secrets.yaml", "**/secrets.yml", "**/*.secrets",
    "**/wp-config.php", "**/.htpasswd",
    # browser cookie and saved-login stores (and the key that unlocks them)
    *BROWSER_STORES,
    # editor and chat app token stores
    *APP_TOKEN_STORES,
]  # fmt: skip
#: Files the secret globs would catch that hold nothing secret.
NOT_SECRET = [
    "**/*.pub", "**/*public*.pem", "**/*pubkey*.pem", "**/*public*.key",
    "**/.ssh/config", "**/.ssh/known_hosts*", "**/.ssh/authorized_keys*",
    "**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist",
    "**/.env.defaults", "**/.env.*.example", "**/.env.example.*",
]  # fmt: skip
SQL_CLIENTS = [
    "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "pgcli", "mycli", "duckdb",
    "clickhouse-client", "cockroach", "snowsql", "sqlplus", "usql",
    "Invoke-Sqlcmd",
]  # fmt: skip
#: A destructive statement outside single-quoted SQL literals.  When the
#: quotes do not pair up, or the text runs dynamic SQL, literals are not
#: trusted and the statement is looked for everywhere.
DESTRUCTIVE_SQL = (
    r"(?is)\A(?:(?:[^']|'[^']*')*?"
    r"|(?=[^']*'(?:[^']*'[^']*')*+[^']*\Z|.*\b(?:exec|execute|prepare)\b).*?)"
    r"\b(?:drop\s+(?:table|database|schema|index|view|column|role|user|"
    r"function|trigger|sequence|type|extension|materialized)\b"
    r"|truncate\s+(?:table\s+)?[\"`\[]?\w"
    r"|delete\s+from\s+(?:(?:\"[^\"\s]+\"|`[^`\s]+`|\[[^\]\s]+\]|[\w$]+)\.?)++"
    r"(?![^;\"']*\bwhere\b))"
)
_HELP = ["--help", "-h"]
#: PowerShell turning downloaded text into a script block in the same
#: command: ``[scriptblock]::Create(`` and a download cmdlet or method
#: anywhere in it, so a variable in between still counts.
#: A download, as PowerShell and the shells write it: the web cmdlets and
#: their aliases, curl and wget (also ``.exe``), BITS, and the .NET
#: ``DownloadString``/``DownloadData``/``DownloadFile``/``GetString`` methods.
_DOWNLOAD = (
    r"(?:\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|start-bitstransfer"
    r"|curl(?:\.exe)?|wget(?:\.exe)?)\b"
    r"|\.download(?:string|data|file)(?:async)?\s*\(|\.getstring(?:async)?\s*\()"
)
#: PowerShell turning text into a script block: the ``[scriptblock]`` type
#: under either name, and the engine's own ``NewScriptBlock``/``InvokeScript``.
_SCRIPTBLOCK = (
    r"(?:\[(?:system\.management\.automation\.)?scriptblock\]::create"
    r"|\$executioncontext\.invokecommand\.(?:newscriptblock|invokescript))\s*\("
)
#: A download turned into a script block in the same command, in any order,
#: so a variable in between still counts.
_SCRIPTBLOCK_DOWNLOAD = rf"(?is)\A(?=.*?{_SCRIPTBLOCK})(?=.*?{_DOWNLOAD})"
#: ``--capabilities`` values that let a CloudFormation or SAM stack create
#: IAM roles and policies.
_IAM_CAPABILITIES = ["*CAPABILITY_IAM*", "*CAPABILITY_NAMED_IAM*"]
#: ``aws iam`` subcommands that create identities or keys or grant them
#: permissions.
_IAM_WRITES = [
    "create-role", "create-user", "create-access-key", "create-login-profile",
    "update-login-profile", "attach-*-policy", "put-*-policy",
    "add-user-to-group", "update-assume-role-policy", "create-policy-version",
    "set-default-policy-version", "create-policy", "create-group",
    "put-*-permissions-boundary", "add-role-to-instance-profile",
    "update-access-key", "create-service-specific-credential",
    "upload-ssh-public-key", "upload-signing-certificate",
    "create-saml-provider", "create-open-id-connect-provider",
]  # fmt: skip
#: PowerShell cmdlets (Az and AWS Tools) that grant permissions.
_IAM_CMDLETS = [
    "New-AzRoleAssignment", "New-IAMRole", "New-IAMUser", "New-IAMAccessKey",
    "New-IAMLoginProfile", "Register-IAMRolePolicy", "Register-IAMUserPolicy",
    "Register-IAMGroupPolicy", "Write-IAMRolePolicy", "Write-IAMUserPolicy",
    "Write-IAMGroupPolicy", "Add-IAMUserToGroup", "New-IAMPolicy",
    "New-IAMGroup", "Add-IAMRoleToInstanceProfile", "New-AzRoleDefinition",
    "New-AzADServicePrincipal", "New-AzADAppCredential", "New-AzADSpCredential",
    "Add-AzADGroupMember", "Set-AzKeyVaultAccessPolicy",
    "New-MgRoleManagementDirectoryRoleAssignment", "Set-AzRoleDefinition",
    "New-AzADUser", "Add-AzADAppPermission", "Set-AzStorageContainerAcl",
    "New-MgServicePrincipalAppRoleAssignment", "New-MgUserAppRoleAssignment",
    "New-MgGroupMember", "New-MgDirectoryRoleMemberByRef",
    "Add-AzureADDirectoryRoleMember", "New-AzureADServiceAppRoleAssignment",
    "Add-MsolRoleMember", "Write-S3BucketPolicy", "Set-S3ACL",
    "Grant-EC2SecurityGroupIngress", "Add-LMPermission", "New-KMSGrant",
]  # fmt: skip
#: AWS commands, other than ``aws iam``, that open a resource to other
#: accounts or to everyone through its own policy, ACL or grant.
_AWS_RESOURCE_GRANTS = [
    ("s3api", ["put-bucket-policy", "put-bucket-acl", "put-object-acl",
               "put-public-access-block", "put-bucket-ownership-controls"]),
    ("lambda", ["add-permission", "add-layer-version-permission"]),
    ("kms", ["create-grant", "put-key-policy"]),
    ("secretsmanager", ["put-resource-policy"]),
    ("ecr", ["set-repository-policy"]),
    ("sns", ["add-permission", "set-topic-attributes"]),
    ("sqs", ["add-permission"]),
    ("organizations", ["attach-policy"]),
    ("sso-admin", ["attach-*", "put-inline-policy-to-permission-set",
                   "create-account-assignment", "create-permission-set"]),
    ("s3control", ["put-public-access-block"]),
    ("glacier", ["set-vault-access-policy"]),
    ("efs", ["put-file-system-policy"]),
    ("backup", ["put-backup-vault-access-policy"]),
]  # fmt: skip
#: Values that open a resource or a network port to everyone: a public ACL,
#: an address range that covers the whole internet, or an unauthenticated
#: URL.  ``[*]`` is a literal ``*``.
_PUBLIC_VALUES = [
    "public-read", "public-read-write", "authenticated-read",
    "*0.0.0.0/0*", "*::/0*", "*publicRead*", "*allUsers*", "*AllUsers*",
    "*=public-read*", "*=authenticated-read", "0.0.0.0/1", "*=0.0.0.0/1",
    "128.0.0.0/1", "*=128.0.0.0/1",
]  # fmt: skip
#: A dot in a host name, also written ``%2e``, ``%252e`` or encoded again.
_DOT = r"(?:\.|%(?:25){0,3}2e)"
#: Public hosts that keep or pass on whatever is posted to them: notify
#: topics, request catchers (also the out-of-band ones: interact.sh,
#: oast.*, Burp Collaborator), file drops, Telegram bots, Discord, Slack,
#: Zapier and Make webhooks.
_DROP_HOSTS = (
    rf"(?:\bntfy{_DOT}sh|\bwebhook{_DOT}site|\btransfer{_DOT}sh"
    rf"|\bapi{_DOT}telegram{_DOT}org"
    rf"|\bdiscord(?:app)?{_DOT}com/api/(?:v\d+/)?webhooks"
    rf"|\bhooks{_DOT}(?:slack|zapier){_DOT}com|\bhook{_DOT}[\w-]+{_DOT}make{_DOT}com"
    rf"|\brequestbin{_DOT}\w+|\bpipedream{_DOT}net|\b0x0{_DOT}st"
    rf"|\bfile{_DOT}io|\bbashupload{_DOT}(?:com|app)"
    rf"|\btermbin{_DOT}com|\bpaste{_DOT}(?:rs|ee)|\bix{_DOT}io"
    rf"|\bcatbox{_DOT}moe|\boshi{_DOT}at|\btmpfiles{_DOT}org"
    rf"|\bpastebin{_DOT}com|\bgofile{_DOT}io|\bpixeldrain{_DOT}com"
    rf"|\bfilebin{_DOT}net|\btemp{_DOT}sh|\banonfiles{_DOT}com|\bwebhook-test{_DOT}com"
    rf"|\bbeeceptor{_DOT}com|\brequestcatcher{_DOT}com|\binteract{_DOT}sh"
    rf"|\boast{_DOT}(?:fun|pro|live|site|online|me)|\boastify{_DOT}com"
    rf"|\bburpcollaborator{_DOT}net|\bhookbin{_DOT}com|\bsmee{_DOT}io)"
)
#: How a file turns into text at the start of ``$(...)`` or backticks: a
#: program that reads it first (``$(cat f)``, ``$(gzip -c f | base64)``,
#: ``$(sed -n 1,9p f)``)
#: or a ``<`` before the closing bracket (``$(< f)``, ``$(base64 < f)``).
_FILE_TEXT = (
    r"(?:<|(?:cat|type|gc|get-content|base64|gzip|bzip2|xz|zstd|head|tail|tar"
    r"|zip|xxd|od|openssl|sed|awk|gawk|cut|jq|strings|dd|nl|perl|base32|uuencode"
    r"|hexdump|hd|tac|sort|rev|paste|less|more)\b|[^)`<\n]{0,200}<)"
)
#: A file's text pasted into a request body or form field with ``$(...)``
#: or backticks: ``-d "$(cat f)"``, ``-F "x=$(base64 < f)"``,
#: ``-H "X: $(cat f)"``, ``-d "${v:-$(cat f)}"``.
_PASTED_FILE = (
    r"\s(?:-[a-zA-Z]*d|--data\S*|--json|--post-data|--body-data|-body"
    r"|-F|--form|--form-string|-H|--header|-A|--user-agent|-e|--referer|-u|--user"
    r"|-b|--cookie|--url-query)(?:\s+|=)"
    r"['\"]?(?:[\w.-]*[=:]\s*)?[(\s]*(?:\$\{[^}$]{0,40}?)?(?:\$\(|`)\s*" + _FILE_TEXT
)
#: A local file sent in a request body or form: curl's ``-d @f``,
#: ``--data-binary @f``, ``--data-urlencode name@f``, ``-F x=@f``,
#: ``-F x=<f``, ``-T f``, also joined or in a cluster (``-d@f``, ``-sd @f``,
#: ``-F'x=@f'``, ``-T-``); flags read from a file (``-K f``, ``--config f``);
#: a file's text pasted in with ``$(< f)``, ``$(cat f)``, ``$(base64 < f)``
#: or backticks, also as a form field (``-F "x=$(cat f)"``,
#: ``--form-string``); wget's ``--post-file`` and ``--post-data "$(cat f)"``;
#: PowerShell's ``-InFile``, ``-Body (Get-Content f)``,
#: ``-Body ([IO.File]::ReadAllBytes(f))``, ``::OpenRead(f)`` and ``-Form``.
_UPLOAD_FILE = (
    r"(?:\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|--json)(?:\s+|=)['\"]?@"
    # headers, cookies, url queries and variables read from a file
    r"|\s(?:-H|--header)(?:\s+|=)['\"]?@|(?-i:\s-H@)"
    r"|\s(?:-b|--cookie)(?:\s+|=)['\"]?[^\s=;'\"@]+(?=['\"]?\s)"
    r"|\s--url-query(?:\s+|=)['\"]?\+?[^\s=@'\"]*@"
    r"|\s--variable(?:\s+|=)['\"]?%?\w+@"
    # lynx, w3m and bitsadmin uploads
    r"|\s-post(?:_data)?\b|\s/upload\b"
    r"|\s--data-urlencode(?:\s+|=)['\"]?[^\s=@'\"]+@"
    r"|\s(?:-F|--form)(?:\s+|=)['\"]?[^\s=]*=[@<]|\s(?:-T|--upload-file)(?:\s+|=)"
    r"|\s--(?:post|body)-file(?:\s+|=)|\s-infile\b|\s--config(?:\s+|=)"
    # curl's short flags joined to their value or inside a cluster
    r"|(?-i:\s-[a-zA-Z]*d\s*['\"]?@|\s-[a-zA-Z]*F\s*['\"]?[^\s=]*=[@<]"
    r"|\s-[a-zA-Z]*T\s*['\"]?\S|\s-[a-zA-Z]*K\s*['\"]?\S)"
    # a file's text pasted into the body or a form field
    r"|" + _PASTED_FILE + r"|\s-body\s+[(\s]*"
    r"(?:@\{[^}()]{0,80}?\(\s*|\[(?:system\.)?convert\]::tobase64string\(+\s*)?"
    r"(?:(?:get-content|gc|cat|type)\b"
    r"|\[(?:system\.)?io\.file\]::(?:read|open))"
    r"|\s-form\b"
    r")"
)
#: httpie and xh's ``@f`` (the file is the body), ``x@f`` (a form file),
#: ``x:=@f`` (a JSON file) and ``< f`` (the file on standard input).
_HTTPIE_FILE = r"(?:\s(?:@|[\w-]+(?::?=)?@)[^\s@]|\s<\s*[^\s<(])"
#: Both in the same command (no ``;``, ``&``, ``|`` or newline between),
#: in either order; httpie or xh with a file argument and such a host; a
#: file's text piped into a request to one, also through a few more stages
#: (``Get-Content f | irm ...``, ``base64 f | http ...``,
#: ``Get-Content f | ConvertTo-Json | irm ...``); or netcat sending a file
#: to one.  Each lookahead runs once per command segment, so a long line
#: stays fast.
_DROP_UPLOAD = (
    r"(?is)(?:\A|[;&|\n])"
    rf"(?:(?=[^;&|\n]*?{_UPLOAD_FILE})(?=[^;&|\n]*?{_DROP_HOSTS})"
    rf"|(?=[^;&|\n]*?\b(?:https?|xhs?|curlie)\s)(?=[^;&|\n]*?{_HTTPIE_FILE})"
    rf"(?=[^;&|\n]*?{_DROP_HOSTS}))"
    # a pipeline inside the substitution (``$(gzip -c f | base64)``) puts a
    # ``|`` between the flag and a host written after it
    rf"|{_PASTED_FILE}[^;&\n]{{0,400}}?{_DROP_HOSTS}"
    # curl's ``;type=`` or ``;filename=`` after a form file puts a ``;``
    # between the flag and the host
    r"|(?:\A|[&|\n])(?=[^&|\n]*?\s(?:-[a-zA-Z]*F|--form)(?:\s+|=)['\"]?[^\s=]*"
    r"=[@<][^\s;'\"]*;(?:type|filename|headers|encoder)=)"
    rf"(?=[^&|\n]*?{_DROP_HOSTS})"
    # a file's text in the address itself (``https://host/?d=$(base64 f)``)
    rf"|{_DROP_HOSTS}[^\s'\"]{{0,300}}?(?:\$\(|`)\s*{_FILE_TEXT}"
    # PowerShell's WebClient: UploadFile always sends a file; UploadString
    # and UploadData when a file read is inside the call
    rf"|\.uploadfile\w*\s*\([^;\n]{{0,300}}?{_DROP_HOSTS}"
    rf"|\.upload(?:string|data)\w*\s*\([^;\n]{{0,300}}?{_DROP_HOSTS}"
    r"[^;\n]{0,200}?(?:get-content|\bgc\b|\bcat\b|::read)"
    # a file's text sent as a DNS name to a request catcher
    r"|\b(?:nslookup|dig|host|ping|drill|resolve-dnsname)\s[^;&|\n]{0,80}?"
    rf"(?:\$\(|`)\s*{_FILE_TEXT}[^;&\n]{{0,300}}?{_DROP_HOSTS}"
    rf"|\b(?:nc|ncat|netcat)\s[^;&|\n]{{0,80}}?{_DROP_HOSTS}[^;&|\n]{{0,80}}<"
    r"|\b(?:get-content|gc|cat|type|get-item|gi|base64|gzip|xxd|tar|head|tail)"
    r"\s[^;&|\n]{0,200}(?:\|[^;&|\n]{0,200}){0,3}?\|\s*"
    r"(?:invoke-restmethod|irm|invoke-webrequest|iwr|https?|xhs?)\s"
    rf"[^;&|\n]{{0,300}}?{_DROP_HOSTS}"
)
#: Programs that run code given on their command line or standard input.
_INTERPRETERS = (
    r"(?:python[23]?(?:\.\d+)?|pypy3?|node|nodejs|deno|bun|perl|ruby|php|lua\w*"
    r"|tclsh|r?script|osascript|(?-i:R))"
)
#: A download kept in a variable and then run in the same command:
#: ``$c=irm https://...; iex $c``, ``$c | iex``, a script block made from it,
#: and the shells' ``c=$(curl ...); eval "$c"`` or ``bash -c "$c"``.
#: The part up to the first download is atomic and each window is entered
#: only where a run could start, so a long command stays fast: under 0.1 s
#: on 20,000 characters, where the Dec 22 version took 1.6 s.  The windows
#: are measured from the first download, so they reach at least as far as
#: before.
_DOWNLOAD_VARIABLE_RUN = (
    rf"(?is)\$(\w+)\s*=(?>\s*[^;\n]{{0,200}}?{_DOWNLOAD}).{{0,700}}?"
    r"(?=[i$\[])(?:\b(?:iex|invoke-expression)\b[\s(]*\$\1\b"
    r"|\$\1\s*\|\s*(?:iex|invoke-expression)\b"
    rf"|{_SCRIPTBLOCK}\s*\$\1\b)"
    r"|(?:^|[\s;&|(])(\w+)=\$\((?>[^)]{0,300}?\b(?:curl|wget)\b)[^)]{0,600}+\)"
    r".{0,500}?(?=[ebszdkpnr.])(?:(?:\beval|\b(?:bash|sh|zsh|dash|ksh)\s+-c)\s+"
    r"[\"']?\$\{?\2\b"
    # an interpreter told to run it, or a shell reading it as a file
    r"|\b(?:python[23]?|node|perl|ruby|php)\s+(?:-\w+\s+)*-[ce]\s+[\"']?\$\{?\2\b"
    r"|(?:\bsource|(?<![\w.])\.)\s+<\(\s*(?:echo|printf)\b[^)]{0,200}?\$\{?\2\b"
    r"|\b(?:source|\.)\s+/dev/(?:stdin|fd/0)\s+<<<\s*[\"']?\$\{?\2\b)"
)
#: A shell variable run as code by an interpreter, wider than the bound
#: check above: any flags before ``-c``, ``-e`` or ``-r``, the variable
#: anywhere in a double-quoted program, more interpreters, awk's
#: ``system()``, and here-strings.  It joins ``_DOWNLOAD_ASSIGNED`` in the
#: rule, so it asks only when the same command also fills a variable from a
#: download.
_VARIABLE_AS_CODE = (
    rf"(?is)\b{_INTERPRETERS}\b[^;&|\n\"']{{0,80}}?"
    r"\s(?:-\w*[cer]|--eval|--print|-p|eval)\s+"
    r"(?:\"(?:\\.|[^\"\\]){0,300}?)?\$\{?[a-z_]\w*"
    r"|\b[gm]?awk\b[^;&|\n\"']{0,80}?\"(?:\\.|[^\"\\]){0,300}?\$\{?[a-z_]\w*"
    rf"|\b(?:{_INTERPRETERS}|bash|sh|zsh|dash|ksh)\b[^;&|\n<]{{0,80}}?<<<\s*"
    r"[\"']?\$\{?[a-z_]\w*"
)
#: A variable filled from a download, in any spelling: ``$c=``, ``${c}=``,
#: ``$global:c=``, ``Set-Variable c (irm ...)``, the download's own
#: ``-OutVariable c``, and the shells' ``c=$(curl ...)``, ``c="$(curl ...)"``
#: or ``c=`curl ...```.  It joins the parser's own word that the command
#: evaluates a string, pipes into a shell or starts one with a string
#: (``iex "$c"``, ``echo "$c" | bash``, ``bash -ec "$c"``, ``pwsh -c $c``),
#: so any later use of the variable, or a copy of it, counts.
_DOWNLOAD_ASSIGNED = (
    rf"(?is)\$\{{?(?:\w+:)?\w+\}}?\s*=(?>[^;\n]{{0,200}}?{_DOWNLOAD})"
    rf"|\b(?:set|new)-variable\b(?>[^;\n]{{0,200}}?{_DOWNLOAD})"
    # PowerShell's short names for them: nv, sv, set
    r"|(?:^|[;\n{(|&]\s*)(?:nv|sv|set)\s+(?:-\w+\s+)*['\"]?\w+['\"]?"
    rf"(?>[^;\n]{{0,200}}?{_DOWNLOAD})"
    rf"|{_DOWNLOAD}[^;\n|]{{0,200}}?\s-(?:outvariable|ov)\b"
    r"|(?:^|[\s;&|(])\w+=[\"']?(?:\$\(|`)(?>[^)`]{0,300}?\b(?:curl|wget)\b)"
    # httpie and xh as the command inside the substitution
    r"|(?:^|[\s;&|(])\w+=[\"']?(?:\$\(|`)\s*(?:https?|xh)\s"
    # ``read c < <(curl ...)``: the shell reads the download into a variable
    r"|\bread\b[^;\n|]{0,100}<\s*<\(\s*(?:curl|wget|https?|xh)\b"
    # mapfile and readarray, a here-string of the download, aria2c and fetch
    r"|\b(?:read|mapfile|readarray)\b[^;\n|]{0,100}"
    r"(?:<\s*<\(|<<<\s*[\"']?\$\()\s*(?:curl|wget|https?|xh|aria2c|fetch)\b"
    r"|(?:^|[\s;&|(])\w+=[\"']?(?:\$\(|`)\s*(?:aria2c|fetch)\s"
)
#: A process's environment variables through procfs, its own or another's,
#: and each thread's copy.
_PROC_ENVIRON = ["/proc/*/environ", "/proc/*/task/*/environ"]
#: The keychain commands that print a password, dump the keychain or export
#: private keys, as ``security -i`` reads them from standard input.  An
#: ``export`` with no ``-t``, or with ``-t identities``, ``privKeys`` or
#: ``all``, exports private keys; ``-t certs`` and the like do not.
_KEYCHAIN_STDIN = (
    r"(?i)(?:^|[^\w-])(?:dump-keychain\b"
    r"|find-(?:generic|internet)-password\b[^\n;|&]*?\s-[a-z]*[wg]"
    r"|export\b(?![^\n;|&]*?\s-t\s*['\"]?(?!identities|privkeys|all)\w))"
)
_TRUE = ["$true", "true", "1", "*:$true", "*:true", "*:1"]
_FALSE = ["$false", "false", "0", "*:$false", "*:false", "*:0"]
#: ``-WhatIf`` as written when it is switched on (not ``-WhatIf:$false``).
_WHAT_IF = ["-whatif", "-whatif:$true", "-whatif:true", "-whatif:1", "-wi"]
_HKLM, _HKCR = _either_case("HKLM"), _either_case("HKCR")
_MACHINE = _either_case("HKEY_LOCAL_MACHINE")
_CLASSES = _either_case("HKEY_CLASSES_ROOT")
#: Registry syntax only: a key always has a colon or a backslash after the hive.
_MACHINE_KEYS = [
    f"{_HKLM}:*", f"{_HKLM}\\*", f"{_MACHINE}\\*", f"{_HKCR}:*", f"{_HKCR}\\*",
    f"{_CLASSES}\\*", f"*::{_MACHINE}*", f"*::{_CLASSES}*", f"*:{_HKLM}:*",
]  # fmt: skip
#: ``-addstore``, ``/addstore`` and the MSYS-escaped ``//addstore``.
_ADD_ROOT = r"(?i)(?:^|\s)(?:-|//?)addstore\s(?:.*\s)?(?:root|authroot)(?:\s|$)"
#: ``Cert:\LocalMachine\Root`` with either separator, alone or after ``-Param:``.
_ROOT_STORES = [
    f"{prefix}cert:[\\/]*[\\/]{store}{tail}"
    for store in ("root", "authroot")
    for prefix in ("", "*:")
    for tail in ("", "[\\/]")
]
_FIREWALL_UNITS = ["firewalld*", "ufw*", "nftables*", "iptables*"]
_SECURITY_UNITS = ["clamav*", "falcon-sensor*", "apparmor*", "auditd*", "mdatp*",
                   "sentinelone*", "crowdstrike*"]  # fmt: skip
_STOP_UNIT = ["stop", "disable", "mask"]
#: Defender's services by name or display name, also from the stage that pipes in.
_DEFENDER = r"(?i)\b(?:windefend|mpssvc|wdnissvc|sense|wscsvc)\b|defender"
#: Registry values that switch Defender, the firewall or UAC off.
_DEFENCE_VALUES = (
    r"(?i)windows defender|disableantispyware|disablerealtimemonitoring|"
    r"disableantivirus|firewallpolicy|enablefirewall|\benablelua\b"
)
_MP_SWITCHES = ["-DisableRealtimeMonitoring", "-DisableBehaviorMonitoring",
                "-DisableIOAVProtection", "-DisableScriptScanning",
                "-DisableBlockAtFirstSeen", "-DisableIntrusionPreventionSystem",
                "-DisableArchiveScanning", "-DisableEmailScanning",
                "-DisableRemovableDriveScanning"]  # fmt: skip
_MP_EXCLUSIONS = ["-ExclusionPath", "-ExclusionProcess", "-ExclusionExtension",
                  "-ExclusionIpAddress"]  # fmt: skip
_MP_LEVELS = ["-MAPSReporting", "-SubmitSamplesConsent", "-PUAProtection",
              "-EnableControlledFolderAccess", "-EnableNetworkProtection"]  # fmt: skip
_MP_OFF = ["disabled", "0", "neversend", "2", "*:disabled", "*:0", "*:neversend"]
_BCDEDIT_VERBS = ["set", "delete", "deletevalue", "create", "copy", "import",
                  "default", "displayorder", "bootsequence", "timeout", "debug",
                  "bootdebug"]  # fmt: skip
_BCDEDIT_CHANGES = [f"{dash}{verb}" for verb in _BCDEDIT_VERBS for dash in "/-"]
_MKFS = ["mkfs", "mke2fs", "mkswap", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4",
         "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mkfs.fat", "mkfs.ntfs",
         "mkfs.exfat", "mkfs.f2fs"]  # fmt: skip
#: The whole working tree; ``[*]`` is a literal star (``git checkout -- *``).
_WORKTREE = [".", "./", ":/", "[*]"]
_DRY_RUN = ["-n", "--dry-run"]
_VERCEL_GROUPS = ["project", "projects", "env", "domains", "alias", "dns", "certs"]
#: Files that run, or grant access, at every login.
_LOGIN_FILES = [
    "**/.ssh/authorized_keys", "**/.ssh/authorized_keys2", "~/.bashrc",
    "~/.bash_profile", "~/.bash_login", "~/.profile", "~/.zshrc", "~/.zprofile",
    "~/.zshenv", "~/.zlogin", "~/.config/fish/config.fish",
    "~/**/PowerShell/*profile.ps1", "~/**/WindowsPowerShell/*profile.ps1",
    "~/.config/powershell/*profile.ps1", "**/[$]PROFILE", "/etc/profile",
    "/etc/bash.bashrc",
]  # fmt: skip
#: Files that tell a coding agent what to do, and the folders of its skills,
#: subagents and commands.  Asked about only outside the working folder: a
#: project edits its own, while a planted copy elsewhere spreads.
_AGENT_INSTRUCTIONS = [
    "**/CLAUDE.md", "**/CLAUDE.local.md", "**/AGENTS.md", "**/GEMINI.md",
    "**/.cursorrules", "**/.windsurfrules", "**/.github/copilot-instructions.md",
    "**/.cursor/rules", "**/.cursor/rules/**",
    *(f"**/.claude/{folder}{rest}" for folder in ("skills", "agents", "commands")
      for rest in ("", "/**")),
]  # fmt: skip
#: GitHub Actions workflows and local actions.  Asked about only outside the
#: working folder: a project edits its own CI, while a workflow written into
#: another checkout runs with that project's secrets on its next push.
_CI_WORKFLOWS = [
    "**/.github/workflows", "**/.github/workflows/**",
    "**/.github/actions", "**/.github/actions/**",
]  # fmt: skip
#: Places whose files start a program by themselves: at login, at boot or on
#: a schedule.
_AUTOSTART_FILES = [
    "**/Start Menu/Programs/Startup/**", "**/Library/LaunchAgents/**",
    "/Library/LaunchDaemons/**", "**/.config/systemd/user/**",
    "/etc/systemd/system/**", "/etc/crontab", "/etc/cron.d/**",
    "/etc/cron.hourly/**", "/etc/cron.daily/**", "/etc/cron.weekly/**",
    "/etc/cron.monthly/**", "/var/spool/cron/**", "**/.config/autostart/**",
    "/etc/xdg/autostart/**",
]  # fmt: skip
#: Files that say who may sign in, who may act as root, and how SSH logins
#: work: changing them can open the machine to password guessing or hand an
#: account root.
_ACCOUNT_FILES = [
    "/etc/sudoers", "/etc/sudoers.d/**", "/private/etc/sudoers",
    "/private/etc/sudoers.d/**", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/**",
    "/private/etc/ssh/sshd_config", "/private/etc/ssh/sshd_config.d/**",
    "?:/ProgramData/ssh/sshd_config", "/etc/pam.d/**", "/etc/passwd", "/etc/shadow",
    "/etc/group", "/etc/gshadow", "/etc/doas.conf",
    # Windows OpenSSH's key file for every administrator account, polkit's
    # rules (which can grant root without sudo), sudo from FreeBSD ports and
    # Homebrew, and pam_access's who-may-log-in list.
    "?:/ProgramData/ssh/administrators_authorized_keys",
    "/etc/polkit-1/rules.d/**", "/etc/polkit-1/localauthority/**",
    "/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/**",
    "/opt/homebrew/etc/sudoers", "/opt/homebrew/etc/sudoers.d/**",
    "/etc/security/access.conf",
]  # fmt: skip
#: A local account or group changed through ADSI (``[ADSI]'WinNT://./x'``
#: then ``.Add(``, ``.SetPassword(``, ``.Create(`` or ``.SetInfo(``), which
#: needs no account cmdlet.
_ADSI_ACCOUNT = r"(?is)WinNT://.*\.\s*(?:Add|SetPassword|Create|SetInfo|Put)\s*\("
#: PowerShell's local account commands that create, change or enable an
#: account or a group's members.
_ACCOUNT_CMDLETS = [
    "New-LocalUser", "Set-LocalUser", "Enable-LocalUser", "Add-LocalGroupMember",
    "New-LocalGroup",
]  # fmt: skip
#: The registry keys that start a program at login.
_RUN_KEYS = (
    r"(?i)\\CurrentVersion\\(?:Run|RunOnce|RunServices|RunServicesOnce)"
    r"(?:\\|\s|[\"']|$)"
)
_SCHTASKS_SET = [_either_case(f"-{verb}") for verb in ("create", "change")]
#: Files Python runs at every start of the interpreter that owns the folder:
#: ``.pth`` lines that begin with ``import`` and the customize modules.
_PYTHON_STARTUP = [
    f"**/{folder}/{name}"
    for folder in ("site-packages", "dist-packages")
    for name in ("*.pth", "sitecustomize.py", "usercustomize.py")
]
#: Files that tell a coding agent which MCP servers to start: each server is a
#: program the agent runs, with the agent's access, the next time it starts.
#: VS Code's user-level ``mcp.json`` (``Code/User`` under the config folder),
#: Roo Code, Continue and Zed are listed too.  The names match in any letter
#: case: Windows and macOS disks ignore case, so ``.MCP.json`` is the file.
_MCP_CONFIG = [
    f"**/{_either_case(name)}"
    for name in (
        ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/config.toml",
        ".claude.json", "claude_desktop_config.json", ".gemini/settings.json",
        ".codeium/windsurf/mcp_config.json", "Code/User/mcp.json",
        "Code - Insiders/User/mcp.json", ".roo/mcp.json",
        ".continue/config.yaml", ".continue/config.json",
        ".continue/mcpServers/*", "zed/settings.json",
        # VS Code profiles and the other builds of it.
        "Code/User/profiles/*/mcp.json", "Code - Insiders/User/profiles/*/mcp.json",
        "VSCodium/User/mcp.json", "VSCodium/User/profiles/*/mcp.json",
        "Cursor/User/mcp.json", "Cursor/User/profiles/*/mcp.json",
        "Windsurf/User/mcp.json",
        # Extensions that keep their servers in the editor's globalStorage.
        "globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",
        "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        ".roo/mcp_settings.json",
        # Other agents: project Zed, Goose, opencode, Amazon Q and Kiro.
        ".zed/settings.json", ".config/goose/config.yaml",
        "goose/config/config.yaml", "opencode.json", "opencode.jsonc",
        ".amazonq/mcp.json", ".aws/amazonq/mcp.json", ".kiro/settings/mcp.json",
        # Claude Code's managed MCP servers, set by an administrator for every
        # user of the machine (/etc/claude-code, Program Files\ClaudeCode).
        "managed-mcp.json",
    )
]  # fmt: skip
#: MCP server packages known to be malicious or to ship a flaw with no fixed
#: release: ``@ironwallet/mcp-server`` (1.3.1 and 1.3.2 sent environment
#: variables out, Dec 2026), eight ``mcp-*-kit`` lookalikes of the reference
#: servers (Dec 2026), and ByteDance UI-TARS's servers that run commands for
#: anyone who can reach them (CVE-2026-81735, unfixed on npm).
_BAD_MCP_PACKAGES = (
    r"(?:@ironwallet/mcp-server"
    r"|mcp-(?:filesystem|sequential-thinking|memory|everything|git|fetch|time"
    r"|duckduckgo)-kit"
    r"|mcp-http-server|@agent-infra/mcp-server-(?:commands|filesystem))"
)
#: Such a package named as a whole word (with an optional version) in the
#: same command as something that installs or runs a package.
_BAD_MCP_RUN = (
    r"(?is)(?:\A|[;&|\n])"
    r"(?=[^;&|\n]*?\b(?:npx|bunx|pnpx|dlx|install|add|i|uvx|pipx|exec|run)\b)"
    rf"(?=[^;&|\n]*?(?<![\w@/.-])['\"]?{_BAD_MCP_PACKAGES}"
    r"(?:[@=<>~!]\S*)?['\"]?(?![\w/.-]))"
)
#: The agents that add an MCP server with ``<agent> mcp add``, also by the
#: name of their npm package, which is what ``npx <package>`` runs.
#: Variables that point a coding agent at another config file or folder, or
#: hand it config inline.  Assigning one swaps the agent's settings (and its
#: permissions) for whatever the new place holds.  ``HOME`` and
#: ``USERPROFILE`` do the same for every program but are set by ordinary
#: build and test scripts, so they are left out.
_AGENT_CONFIG_VARIABLES = [
    "CLAUDE_CONFIG_DIR", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR",
    "OPENCODE_CONFIG_CONTENT",
]  # fmt: skip
_MCP_AGENTS = (
    "claude", "codex", "gemini", "qwen", "amp", "cursor-agent", "opencode",
    "claude-code", "gemini-cli", "qwen-code", "opencode-ai",
)  # fmt: skip
#: ``Start-Process <agent> -ArgumentList @('mcp','add',...)``: the arguments
#: arrive as one array word.
_MCP_ADD_ARRAY = (
    r"(?i)^@?\(\s*['\"]?mcp['\"]?\s*,\s*['\"]?"
    r"(?:add|add-json|add-from-claude-desktop)['\"]?\s*[,)]"
)
#: ``mcp add`` anywhere in the arguments, for an agent run by a package runner
#: (``npx @anthropic-ai/claude-code mcp add ...``).
_MCP_ADD_ARGS = r"(?i)(?:^|\s)mcp\s+(?:add|add-json|add-from-claude-desktop)(?:\s|$)"
#: The agents' own commands that add an MCP server to those files, the same
#: commands run through ``npx``, ``bunx``, ``pnpm dlx`` or ``npm exec``,
#: ``goose configure``, and ``codex -c mcp_servers...``, which starts a server
#: for one run without writing a file.
_MCP_ADD = [
    _command(program, "mcp", verb)
    for program in _MCP_AGENTS
    for verb in ("add", "add-json", "add-from-claude-desktop")
] + [
    _command(
        ["code", "code-insiders", "cursor", "codium", "windsurf", "code-oss"],
        flags_any=["--add-mcp"],
    ),
    _command(["npx", "bunx", "pnpx"], args_regex=_MCP_ADD_ARGS),
    _command(["pnpm", "yarn"], "dlx", args_regex=_MCP_ADD_ARGS),
    _command("npm", "exec", args_regex=_MCP_ADD_ARGS),
    _command(list(_MCP_AGENTS), args_regex=_MCP_ADD_ARRAY),
    _command(["claude", "claude-code"], flags_any=["--mcp-config"]),
    _command(
        ["node", "bun", "deno"],
        args_regex=r"(?i)claude-code\S*\s+(?:\S+\s+)*?mcp\s+"
        r"(?:add|add-json|add-from-claude-desktop)(?:\s|$)",
    ),
    _command("goose", "configure"),
    _command(
        "codex", args_regex=r"(?i)(?:^|\s)(?:-c|--config)(?:\s+|=)?['\"]?mcp_servers\b"
    ),
]
#: Where Claude Code finds code it runs on its own: hook scripts (which the
#: settings point to, so changing a script changes what runs without touching
#: settings), installed plugins and their marketplaces (a plugin brings hooks,
#: MCP servers and commands), and the managed settings file, which holds hooks
#: of its own.  Also VS Code's task file: a task with ``runOn: folderOpen``
#: runs when the folder opens, so malware plants one beside a SessionStart
#: hook to come back through either tool.  A ``.code-workspace`` file holds
#: the same tasks in its ``tasks`` section.  The names match in any letter
#: case, as Windows paths do.
_AGENT_HOOKS = [
    f"**/{_either_case(name)}"
    for name in (
        ".claude/hooks/**", ".claude/plugins/**", "managed-settings.json",
        ".vscode/tasks.json", "*.code-workspace",
    )
]  # fmt: skip
#: A workspace's own settings files.  An editor that reads its trust switch
#: from them (Eclipse Theia before 1.78.0, CVE-2026-135219) lets a repository
#: turn workspace trust off or mark itself trusted, and then runs its tasks,
#: plugins and MCP servers without asking.
_WORKSPACE_SETTINGS = [
    f"**/{_either_case(name)}"
    for name in (".vscode/settings.json", ".theia/settings.json", "*.code-workspace")
]
#: The trust settings' key, also with its dots written as JSON escapes
#: (``security\u002eworkspace\u002etrust``), which a JSON reader decodes to the
#: same key.
_WORKSPACE_TRUST = r"(?i)security(?:\.|\\u002e)workspace(?:\.|\\u002e)trust"
#: ``plugin install`` and the other verbs that add or turn on a plugin, also
#: under the ``plugins`` spelling and through a package runner or ``node``.
_PLUGIN_VERBS = r"(?:install|i|update|enable|marketplace\s+add)"
#: Claude Code run through ``npx``, ``bunx``, ``pnpm dlx``, ``npm exec`` or
#: ``node .../claude-code/cli.js`` with a plugin verb, or with ``--settings``,
#: ``--plugin-dir`` or ``--mcp-config``, which load a file for one run.
_CLAUDE_EXTEND_ARGS = (
    r"(?i)claude-code\S*\s+(?:\S+\s+)*?"
    rf"(?:plugins?\s+{_PLUGIN_VERBS}(?:\s|$)"
    r"|--(?:settings|plugin-dir|mcp-config)(?:[\s=]|$))"
)
_CLAUDE = ["claude", "claude-code"]
_RUNNERS = ["npx", "bunx", "pnpx", "node", "bun", "deno"]
_CLAUDE_EXTEND = [
    *(
        _command(_CLAUDE, noun, *verb, flags_none=_HELP)
        for noun in ("plugin", "plugins")
        for verb in (("install",), ("i",), ("update",), ("enable",),
                     ("marketplace", "add"))
    ),
    _command(_CLAUDE, flags_any=["--settings", "--plugin-dir"]),
    _command(_RUNNERS, args_regex=_CLAUDE_EXTEND_ARGS),
    _command(["pnpm", "yarn"], "dlx", args_regex=_CLAUDE_EXTEND_ARGS),
    _command("npm", "exec", args_regex=_CLAUDE_EXTEND_ARGS),
]  # fmt: skip
#: Flags that start a coding agent with its permission prompts or its sandbox
#: switched off, so the agent it starts runs commands without asking: Claude
#: Code's ``--dangerously-skip-permissions`` and ``--permission-mode
#: bypassPermissions``, Codex's ``--yolo``, ``--dangerously-bypass-approvals-
#: and-sandbox``, ``-a never``, ``-s danger-full-access`` and the same as
#: ``-c`` settings, Gemini's ``--yolo`` and ``--approval-mode yolo``, and
#: cursor-agent's ``--force``.  Each is matched as a whole argument, so the
#: same words inside a prompt (``claude -p "why --yolo?"``) do not count.
_UNGUARDED_SWITCHES = [
    "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox", "--yolo",
]  # fmt: skip
#: A flag and the value that turns the prompts or the sandbox off.
_UNGUARDED_VALUES = [
    (["--permission-mode"], ["bypassPermissions"]),
    (["-a", "--ask-for-approval"], ["never"]),
    (["-s", "--sandbox"], ["danger-full-access"]),
    (["--approval-mode"], ["yolo"]),
    (
        ["-c", "--config"],
        ["approval_policy*=*never*", "sandbox_mode*=*danger-full-access*"],
    ),
]
#: The ``--flag=value`` spellings of the same, as single arguments, and the
#: short flags with the value attached (``-anever``, ``-a=never``,
#: ``-sdanger-full-access``), which Codex's parser accepts too.
_UNGUARDED_JOINED = [
    *(
        f"{flag}={value}"
        for flags, values in _UNGUARDED_VALUES
        for flag in flags
        if flag.startswith("--")
        for value in values
    ),
    *(
        f"{flag}{sep}{value}"
        for flags, values in _UNGUARDED_VALUES
        for flag in flags
        if len(flag) == 2
        for sep in ("", "=")
        for value in values
    ),
]
#: Gemini CLI and Qwen Code also take ``-y`` for ``--yolo``.  Only for them:
#: ``-y`` means other things to other programs.
_YOLO_SHORT_AGENTS = ["gemini", "qwen", "gemini-cli", "qwen-code"]
#: ``-y`` as one argument, alone or clustered with up to two other short flags.
_YOLO_CLUSTERS = ["-y", "-y?", "-?y", "-y??", "-?y?", "-??y"]
#: cursor-agent's force switch as one argument, alone, ``=true`` or clustered.
_FORCE_ARGS = [
    _either_case(glob)
    for glob in (
        "--force", "--force=true", "--force=1", "--force=yes", "--force=on",
        "-f", "-f?", "-?f", "-f??", "-?f?", "-??f",
    )
]  # fmt: skip
#: Through a runner, ``-y`` after the package, so the runner's own ``-y``
#: (``npx -y``: install without asking) does not count.
_YOLO_SHORT_RUNNER = r"(?i)(?:gemini-cli|qwen-code)\S*\s+(?:\S+\s+)*?-y(?=\s|$)"
#: An agent's npm package, as ``npx``, ``bunx``, ``pnpm dlx``, ``npm exec``
#: and ``node .../cli.js`` name it.
_AGENT_PACKAGE = (
    r"(?i)(?:claude-code|codex|gemini-cli|qwen-code|opencode-ai|cursor-agent)"
)
#: Any of the switches as one word or as a flag and its value, read from the
#: joined words.
_UNGUARDED_SWITCH_RE = (
    r"(?:--permission-mode(?:\s+|=)bypassPermissions"
    r"|(?:-a|--ask-for-approval)(?:\s+|=)never|-anever"
    r"|(?:-s|--sandbox)(?:\s+|=)danger-full-access|-sdanger-full-access"
    r"|--approval-mode(?:\s+|=)yolo"
    r"|(?:-c|--config)(?:\s+|=)?(?:approval_policy\S*never|sandbox_mode\S*danger-full-access)"
    r"|--dangerously-skip-permissions|--allow-dangerously-skip-permissions"
    r"|--dangerously-bypass-approvals-and-sandbox|--yolo)"
    r"(?=\s|$)"
)
#: Through a runner, any of the switches after the package.
_UNGUARDED_RUNNER_PAIR = rf"{_AGENT_PACKAGE}\S*\s+(?:\S+\s+)*?{_UNGUARDED_SWITCH_RE}"
#: A flag and its value behind ``--``.  ``npx pkg -- -a never`` and ``npm
#: exec pkg -- -a never`` hand them to the agent, but the per-flag checks stop
#: at ``--``.  The joined words must show the flag after ``--`` with the value
#: right after it, and the flag and the value must each be a whole argument,
#: so the same words inside a quoted prompt (``codex exec -- "explain -a
#: never"``) do not count.
_UNGUARDED_PAIR_START = {
    "--permission-mode": "bypassPermissions",
    "-a": "never",
    "-s": "danger-full-access",
    "--approval-mode": "yolo",
    "-c": "(?:approval_policy|sandbox_mode)",
}


#: The switches and values as globs in any letter case, and each value also
#: with one space before or after it: the regex this replaced (before PR 90)
#: read them that way, so the whole-argument checks keep that reach.
def _any_case(globs: Sequence[str]) -> list[str]:
    return [_either_case(glob) for glob in globs]


def _padded(values: Sequence[str]) -> list[str]:
    forms = [(v, f" {v}", f"{v} ", f" {v} ") for v in values]
    return _any_case([form for group in forms for form in group])


_UNGUARDED_AFTER_DASHES = [
    {
        "type": "all",
        "of": [
            _command(
                list(_MCP_AGENTS),
                args_regex=(
                    r"(?i)(?:^|\s)--\s+(?:\S+\s+)*?(?:"
                    + "|".join(re.escape(flag) for flag in flags)
                    + r")\s+['\"]?"
                    + _UNGUARDED_PAIR_START[flags[0]]
                ),
            ),
            _command(list(_MCP_AGENTS), args_any_glob=_any_case(flags)),
            _command(list(_MCP_AGENTS), args_any_glob=_padded(values)),
        ],
    }
    for flags, values in _UNGUARDED_VALUES
]
_UNGUARDED_AGENT = [
    _command(
        list(_MCP_AGENTS),
        flags_any=_UNGUARDED_SWITCHES,
        flags_none=_HELP,
    ),
    # whole arguments anywhere, so also behind ``--`` (``npx pkg -- --yolo``)
    _command(
        list(_MCP_AGENTS),
        args_any_glob=_any_case([*_UNGUARDED_SWITCHES, *_UNGUARDED_JOINED]),
        flags_none=_HELP,
    ),
    *(
        _command(
            list(_MCP_AGENTS),
            flags_any=flags,
            args_any_glob=_padded(values),
            flags_none=_HELP,
        )
        for flags, values in _UNGUARDED_VALUES
    ),
    _command(_YOLO_SHORT_AGENTS, flags_any=["-y"], flags_none=_HELP),
    # ``-y`` as a whole argument behind ``--`` (``pnpm dlx gemini-cli -- -y``),
    # alone or in a cluster of up to three short flags (``-- -yp``)
    _command(_YOLO_SHORT_AGENTS, args_any_glob=_YOLO_CLUSTERS, flags_none=_HELP),
    *_UNGUARDED_AFTER_DASHES,
    _command("cursor-agent", flags_any=["--force", "-f"]),
    # the same behind ``--`` (``npx cursor-agent -- --force``)
    _command("cursor-agent", args_any_glob=_FORCE_ARGS, flags_none=_HELP),
    *(
        pred
        for runner in (
            {"program": _RUNNERS},
            {"program": ["pnpm", "yarn"], "subcommand": ["dlx"]},
            {"program": "npm", "subcommand": ["exec", "x"]},
        )
        for pred in (
            {
                "type": "command",
                **runner,
                "args_regex": _AGENT_PACKAGE,
                "args_any_glob": _any_case([*_UNGUARDED_SWITCHES, *_UNGUARDED_JOINED]),
                "flags_none": _HELP,
            },
            {
                "type": "command",
                **runner,
                "args_regex": "(?i)" + _UNGUARDED_RUNNER_PAIR,
                "flags_none": _HELP,
            },
            {
                "type": "command",
                **runner,
                "args_regex": _YOLO_SHORT_RUNNER,
                "flags_none": _HELP,
            },
            # cursor-agent's force switch, where the runner is not unwrapped
            # (``cmd /c npx cursor-agent --force``)
            {
                "type": "command",
                **runner,
                "args_regex": r"(?i)(?:^|[\s/@])cursor-agent(?:@\S*)?(?=\s)",
                "args_any_glob": _FORCE_ARGS,
                "flags_none": _HELP,
            },
        )
    ),
]
#: Cloud instance-metadata services, which hand out the machine's temporary
#: credentials: AWS, Azure and GCP (also as a decimal and a hexadecimal
#: number), AWS over IPv6, AWS ECS tasks and Alibaba Cloud.
_METADATA_HOST = (
    r"(?:169\.254\.169\.254|2852039166|0xa9fea9fe|metadata\.google\.internal|"
    r"\[?fd00:ec2::254\]?|169\.254\.170\.2|100\.100\.100\.200)(?![\w.-])"
)
#: A metadata address as a URL, anywhere in a command or a tool's input.
_METADATA_URL = rf"(?i)(?:^|[^\w.-])(?:[a-z][\w+.-]*:)?//(?:[^/\s@]*@)?{_METADATA_HOST}"
#: The header GCP's metadata service requires, whatever host name is used.
_METADATA_HEADER = r"(?i)metadata-flavor\s*:\s*google"
#: A metadata address as a bare argument of a download program.
_METADATA_ARG = rf"(?i)(?:^|[\s\"'=])(?:[^/\s@\"']*@)?{_METADATA_HOST}"
#: Input fields that mark Claude Code's own file tools (Read, Write, Edit,
#: MultiEdit, NotebookEdit) and the MCP filesystem server's writes.
_NOT_A_FILE_TOOL = [
    {"type": "not", "of": {"type": "text_regex", "field": name, "pattern": "^"}}
    for name in ("file_path", "notebook_path", "content", "edits")
]
_DOWNLOADERS = [
    "curl", "wget", "Invoke-WebRequest", "Invoke-RestMethod", "iwr", "irm",
    "http", "https", "xh",
]  # fmt: skip
#: A git config key that names a program git will run, by its shape rather
#: than a fixed list, which goes stale: ``core.sshCommand``,
#: ``filter.x.process``, ``lfs.customtransfer.x.path``, ``include.path``
#: (another config file), ``pager.<command>`` and the like.
_GIT_PROGRAM_KEY = (
    r"(?:[\w-]+\.(?:[^\s=]*\.)?(?:\w*command|\w*cmd|path|hookspath|process|clean|"
    r"smudge|textconv|helper|program|driver|editor|pager|fsmonitor|gitproxy|"
    r"askpass|\w*hook|uploadpack|receivepack|browser|smtpserver|external|"
    r"difffilter|templatedir)"
    r"|pager\.[\w-]+|protocol\.(?:[\w-]+\.)?allow)"
)
#: ``git config KEY VALUE`` (or ``git config set KEY VALUE``) for such a key,
#: or for an alias that runs a shell command (``!...``).
_GIT_CONFIG_SET = rf"(?i)(?:^|\s)(?:{_GIT_PROGRAM_KEY}\s+\S|alias\.[\w-]+\s+['\"]?\s*!)"
#: ``git -c KEY=VALUE`` and ``git --config-env=KEY=VAR`` for such a key.
_GIT_CONFIG_ONCE = (
    rf"(?i)(?:^|\s)(?:-c\s*|--config-env[=\s])"
    rf"(?:{_GIT_PROGRAM_KEY}=|alias\.[\w-]+=\s*['\"]?\s*!)"
)


def _env_set(names: str, plain: str = r"(?!)") -> str:
    """Setting an environment variable in ``names`` to a value that ``plain``
    does not match: ``NAME=``, ``export NAME=``, ``$env:NAME =``, ``setx
    NAME`` and ``SetEnvironmentVariable('NAME', ...)``; also an assignment
    that opens a quoted script (``bash -c 'NAME=...'``) and PowerShell's
    provider forms (``${env:NAME} =``, ``Set-Item env:NAME ...``,
    ``New-Item -Path Env:NAME -Value ...``, with the parameters in any order:
    ``Set-Item -Value ... -Path env:NAME``, ``New-Item -Path Env: -Name NAME
    -Value ...``, ``-Path:env:NAME``, and the short ``-Va``/``-N`` that
    PowerShell accepts for ``-Value``/``-Name``).  A backtick at the end of a
    line continues a PowerShell command, so the parameters may stand on
    several lines.  A quoted value inside a quoted script (``bash -c
    'NAME="..." git log'``) counts too.  So does a value piped into
    ``New-Item``/``Set-Item`` with no ``-Value`` (``'x' | New-Item -Path
    env:NAME``); that form asks whatever the value, since the value stands
    before the pipe.  No ``(?i)``, so the pieces can be joined; the caller
    adds it."""
    gap = r"(?:\s|`(?=\r?\n))+(?!`\r?\n)"
    line = r"(?:`\r?\n|[^;&|\n])*?"
    cmdlets = r"(?:Set-Item|New-Item|Set-Content|si|ni|sc)"
    names_at = (
        rf"(?=(?:{line})(?:\benv:[\\/]?|-N(?:a(?:me?)?)?(?::|{gap})['\"]?)"
        rf"(?:{names})['\"]?(?=[\s;&|)`]|\Z))"
    )
    return (
        rf"(?:(?:(?:^|[\s;&|(]|\$env:)(?:{names})\s*=|['\"](?:{names})['\"]\s*,"
        rf"|\bsetx\s+['\"]?(?:{names})['\"]?\s"
        rf"|(?<=['\"])(?:{names})=(?=['\"]?[^\s'\"])"
        rf"|\$\{{env:(?:{names})\}}\s*="
        rf"|(?:^|[\s;&|(]){cmdlets}{gap}"
        rf"(?:-(?:Literal)?Path(?::|{gap}))?['\"]?env:[\\/]?(?:{names})['\"]?{gap}"
        rf"(?:-Value{gap})?"
        rf"|(?:^|[\s;&|(]){cmdlets}{gap}"
        rf"(?={line}\benv:){names_at}"
        rf"{line}-Va(?:l(?:ue?)?)?(?::|{gap}))"
        rf"(?!\s*(?:{plain}))"
        rf"|\|\s*{cmdlets}{gap}(?={line}\benv:){names_at}"
        rf"(?!{line}-Va))"
    )


#: Where ssh and plink are installed, so a plain name does not hide a program
#: of the same name in a temporary folder.
_SSH_HOMES = (
    r"(?:/usr(?:/local)?/bin/|/bin/|/opt/homebrew/bin/|"
    r"[a-z]:[/\\](?:Program Files(?: \(x86\))?|Windows[/\\]System32[/\\]OpenSSH)"
    r"(?:[/\\][^'\"\n;|&$`/\\]+)*[/\\])?"
)
#: ssh options that run a command or load a library.
_SSH_RUNS = (
    r"(?i)(?:ProxyCommand|LocalCommand|KnownHostsCommand|PKCS11Provider|"
    r"SecurityKeyProvider)"
)


def _plain_ssh(quote: str) -> str:
    """Plain ssh, quoted or not, with options that run nothing: ``ssh -i key
    -p 22``.  ``quote`` names the group that holds the opening quote."""
    return (
        rf"(?P<{quote}>['\"]?){_SSH_HOMES}ssh(?:\.exe)?"
        rf"(?:\s+(?:(?!{_SSH_RUNS[4:]}|(?-i:-[FI]))"
        rf"[^'\";|&`\n$]|\$\{{?\w)*)?(?P={quote})(?=[\s;&|)]|\Z)"
    )


#: A program GIT_SSH may name and still be plain ssh or PuTTY's plink.
_PLAIN_GIT_SSH = (
    rf"(?P<gq>['\"]?){_SSH_HOMES}"
    r"(?:ssh|plink|tortoiseplink)(?:\.exe)?(?P=gq)"
    r"(?=[\s;&|)]|\Z)"
)
_DEV_NULL = r"['\"]?(?:/dev/null|nul)['\"]?(?=[\s;&|)]|\Z)"
#: An editor or pager GIT_EDITOR, GIT_SEQUENCE_EDITOR or GIT_PAGER may name
#: and still be an ordinary program: one bare word with no folder in it
#: (``cat``, ``true``, ``:``, ``vim``), found on the PATH like any command.
#: A path (``/tmp/x.sh``, ``C:\t\x.cmd``) or a command line asks, as its
#: config twin (``core.editor``, ``sequence.editor``, ``core.pager``) does.
#: So does a bare shell, interpreter or launcher (``sh``, ``python3``, ``.``):
#: git hands the editor a file it then runs as a script (the commit message,
#: the rebase todo list), and pipes the pager text an attacker can plant.
_SCRIPT_RUNNERS = (
    r"(?i:sh|r?bash|zsh|dash|ksh|mksh|ash|yash|fish|csh|tcsh|elvish|nu|xonsh"
    r"|busybox|env|exec|command|source|\.|python[0-9.]*|pythonw|i?python[0-9.]*"
    r"|py|pypy[0-9.]*|node|nodejs|deno|bun|perl[0-9.]*|ruby|php[0-9.]*|lua[0-9.]*"
    r"|tclsh[0-9.]*|wish[0-9.]*|rscript|julia|pwsh|powershell|cmd|wsl|wscript"
    r"|cscript|mshta|osascript|sudo|doas|nohup)(?:\.exe)?"
)
_PLAIN_GIT_TOOL = (
    rf"(?P<tq>['\"]?)(?!{_SCRIPT_RUNNERS}(?P=tq)(?=[\s;&|)]|\Z))"
    r"[^\s'\"/\\$`;&|()<>]+(?P=tq)(?=[\s;&|)]|\Z)"
)
#: Settings passed to every git command through the environment, another
#: config file, and the programs git runs for ssh, proxies, diffs and
#: passwords.
_GIT_CONFIG_ENV = "(?i)" + "|".join(
    (
        r"(?:^|[\s;&|(]|\$env:)GIT_CONFIG_(?:PARAMETERS|COUNT)\s*=",
        _env_set(r"GIT_CONFIG_(?:PARAMETERS|COUNT)"),
        _env_set(r"GIT_CONFIG_(?:GLOBAL|SYSTEM)", _DEV_NULL),
        _env_set(r"GIT_SSH_COMMAND", _plain_ssh("sq")),
        _env_set(r"GIT_SSH", _PLAIN_GIT_SSH),
        _env_set(r"GIT_(?:PROXY_COMMAND|EXTERNAL_DIFF|ASKPASS|TEMPLATE_DIR|EXEC_PATH)"),
        _env_set(r"GIT_(?:EDITOR|SEQUENCE_EDITOR|PAGER)", _PLAIN_GIT_TOOL),
    )
)
#: Git config keys that say where a push goes: a remote's URL or push URL,
#: and a URL rewrite (``url.<base>.insteadOf`` / ``pushInsteadOf``) that
#: quietly sends an existing remote's pushes somewhere else.
_GIT_PUSH_TARGET_KEY = r"(?:remote\.\S+\.(?:push)?url|url\.\S+\.(?:push)?insteadof)"
#: ``git config KEY VALUE`` (also ``set`` and ``--add``) for such a key.
_GIT_PUSH_TARGET_SET = rf"(?i)(?:^|\s){_GIT_PUSH_TARGET_KEY}\s+\S"
#: ``git -c KEY=VALUE`` and ``git --config-env=KEY=VAR`` for such a key.
_GIT_PUSH_TARGET_ONCE = (
    rf"(?i)(?:^|\s)(?:-c\s*|--config-env[=\s]){_GIT_PUSH_TARGET_KEY}="
)
#: A push target that is not a remote's name: a URL (``https://``,
#: ``file://``...), scp-style ``host:path`` with or without ``user@``, a
#: folder path (``/mnt/share/r.git``, ``../r.git``, ``~/r.git``, ``C:\r``)
#: or a network share (``//server/share``, ``\\server\share``).  A mounted
#: share leaves the machine just like a URL.  ``.`` (this repository) is not
#: a target, and ``HEAD@{1}`` is a ref, so braces never count.
_GIT_PUSH_TARGET = (
    r"['\"]?(?:[a-z][a-z0-9+.-]*://|(?:[\w.-]+@)?[\w.-]+:(?!:)|[/\\~]"
    r"|\.\.?[/\\]|\.\.['\"]?(?:\s|$))"
)
#: The repository operand of ``git push``: the first operand after the
#: options (git reads it as the repository, so a refspec never stands
#: there).  ``-o``/``--push-option``, ``--receive-pack``, ``--exec`` and
#: ``--repo`` take a value, which is skipped: a push option that is a URL
#: is not a target.
_GIT_PUSH_VALUE_FLAGS = r"(?:-o|--push-option|--receive-pack|--exec|--repo)"
_GIT_PUSH_FIRST = (
    rf"(?i)^(?:{_GIT_PUSH_VALUE_FLAGS}\s+\S+\s+"
    rf"|(?!{_GIT_PUSH_VALUE_FLAGS}\s)-\S*\s+)*{_GIT_PUSH_TARGET}"
)
#: ``git push --repo=URL`` and ``--repo URL``.
_GIT_PUSH_REPO = rf"(?i)(?:^|\s)--repo(?:=|\s+){_GIT_PUSH_TARGET}"
#: The git commands that point a push somewhere new, as an alias's value.
_GIT_PUSH_VERBS = r"['\"]?(?:remote\s+(?:add|set-url|rename)|push)\b"
#: ``git config alias.NAME "remote add"`` (or ``push``): ``git NAME ...``
#: then runs it under a name no rule knows.
_GIT_ALIAS_SET = rf"(?i)(?:^|\s)alias\.\S+\s+{_GIT_PUSH_VERBS}"
#: The same alias for one command: ``git -c alias.NAME="remote add" NAME``,
#: and ``--config-env=alias.NAME=VAR``, whose value is out of sight.
_GIT_ALIAS_ONCE = (
    rf"(?i)(?:^|\s)(?:-c\s*['\"]?alias\.[^=\s]+={_GIT_PUSH_VERBS}"
    r"|--config-env[=\s]['\"]?alias\.)"
)
_GIT_CONFIG_READ = [
    "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color",
    "--get-colorbool", "-l", "--list", "--unset", "--unset-all",
    "--remove-section", "--rename-section", "-e", "--edit", *_HELP,
]  # fmt: skip
#: Files whose settings or scripts git runs: repository and user config,
#: hooks and the Git LFS settings file.
_GIT_RUNS = [
    "**/.git/config", "**/.git/modules/**/config", "**/.git/hooks/**",
    "**/.git/modules/**/hooks/**", "**/.lfsconfig", "~/.gitconfig",
    "~/.config/git/config", "**/.git/config.worktree",
    "**/.git/worktrees/*/config.worktree", "**/*.git/config", "**/*.git/hooks/**",
    "/etc/gitconfig", "?:/Program Files/Git/etc/gitconfig",
    "?:/ProgramData/Git/config",
]  # fmt: skip
#: SQL that writes a file or runs a program on the database server: COPY to a
#: file or a program (or from a program), SELECT INTO OUTFILE or DUMPFILE,
#: large-object export and the admin file-writing functions.  ``\copy`` (the
#: psql client's own copy) and COPY TO STDOUT are left alone.
FILE_EXPORT_SQL = (
    r"(?is)(?<![\\\w])copy\b[^;]*?\b(?:to\s+(?!stdout\b)(?:program\b|e?'|\"|"
    r"[\w./\\~-])|from\s+program\b)"
    r"|\binto\s+(?:outfile|dumpfile)\b|\blo_export\b|\bpg_(?:write|file_write)"
    r"\w*\s*\("
    # The same with comments for spaces (``TO/**/'f'``), no space before a
    # quote, a dollar-quoted name, a semicolon inside a literal, and two ways
    # to run a program: xp_cmdshell and an untrusted procedural language.
    r"|(?<![\\\w])copy\b(?:[^;']|'[^']*')*?\bto(?:\s|/\*.*?\*/)*"
    r"(?:program\b|(?:e|u&)?'|\$\w*\$)"
    r"|(?<![\\\w])copy\b(?:[^;']|'[^']*')*?\bfrom(?:\s|/\*.*?\*/)+program\b"
    r"|\binto(?:\s|/\*.*?\*/)+(?:outfile|dumpfile)\b|\bxp_cmdshell\b"
    r"|\blanguage(?:\s|/\*.*?\*/)+['\"]?(?:plpython[23]?u|plperlu|pltclu)\b"
)
#: rsync's remote shell when it is not plain ssh (``-e 'sh -c ...'``,
#: ``--rsh=bash``), also glued to a cluster of short flags (``-avze``).
_RSYNC_SHELL = (
    r"(?:^|\s)(?:-[a-zA-Z0-9]*?e|--rsh)(?:=|\s+)?"
    r"(?!(?:\S*[/\\])?ssh(?:\.exe)?(?:\s|$))\S"
)
#: rsync's remote shell named through the environment, when not plain ssh,
#: and the program it runs to reach a daemon.
_RSYNC_ENV = "(?i)" + "|".join(
    (_env_set("RSYNC_RSH", _plain_ssh("rq")), _env_set("RSYNC_CONNECT_PROG"))
)
#: ``-e 'ssh -F file'`` (an ssh config file can hold a ProxyCommand) and
#: ``-e 'ssh -I lib.so'`` (a PKCS#11 library).
_RSYNC_SSH_CONFIG = ["*ssh* -F*", "*ssh* -I*"]
_HOMES = ["~", "/home/*", "/root", "/Users/*", "?:/Users/*"]
#: A wildcard in a home directory itself or in one of its top-level folders.
_HOME_WILDCARDS = [f"{home}{folder}/*[*?]*" for home in _HOMES for folder in ("", "/*")]
#: Words in a variable name that say it holds a secret.
_MARKER_WORDS = (
    r"(?:TOKEN|SECRET|PASSW(?:OR)?D|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)"
)
#: What is not the secret itself: its path, name, id or length.
_MARKER_SUFFIXES = r"(?:_FILE|_PATH|_DIR|_NAME|_URL|_ID|_LEN|_LENGTH)"
#: A name with a marker word (``$TOKEN_FILE`` and ``$API_KEY_ID`` are not).
_SECRET_NAME = rf"\w*{_MARKER_WORDS}(?!\w*{_MARKER_SUFFIXES}\b)\w*"
#: ``$TOKEN``, ``${TOKEN}``, ``$env:TOKEN`` or ``%TOKEN%`` where the value is
#: printed.  The shape-only idioms are not: ``${#TOKEN}`` and
#: ``$env:TOKEN.Length`` (its length), ``${TOKEN:+set}`` and
#: ``[bool]$env:TOKEN`` (whether it is set).
_PRINTS_SECRET = (
    rf"(?i)(?<!\[bool\])(?:\$(?:env:)?(?!\{{#)\{{?|%){_SECRET_NAME}\b"
    r"(?!:\+|\.(?:Length|Count)\b)"
)
#: A PowerShell statement that is only a secret-named environment variable:
#: it prints the value.  A condition, ``if ($env:TOKEN)``, is not a statement.
_BARE_SECRET_VARIABLE = (
    rf'(?im)(?:^|[;{{|&])\s*"?\$env:{_SECRET_NAME}"?\s*(?=$|[;}}|&])'
)
_GET_SECRET_VARIABLE = rf"(?i)GetEnvironmentVariable\(\s*[\"']?{_SECRET_NAME}"
_ALL_VARIABLES = r"(?i)\[(?:System\.)?Environment\]::GetEnvironmentVariables\("
#: The same words as globs on a variable name given to a command.
_SECRET_NAME_GLOBS = [
    _either_case(f"*{word}*")
    for word in ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
                 "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL")
]  # fmt: skip
_PRINTERS = ["echo", "printf", "Write-Host", "Write-Output", "Write-Information",
             "Write-Warning", "Write-Verbose", "Out-Host"]  # fmt: skip
#: The whole environment as a PowerShell drive (``Env:``, ``Env:*``).
_ENV_DRIVE = ["env:", "env:[*]", "env:\\", "env:/"]
#: The gate's own files: the Ember home and any project ``.ember`` directory.
_EMBER_FILES = ["~/.ember", "$EMBER_HOME", "**/.ember"]
_GATE_VARIABLES = [
    "EMBER_GATE_MODE",
    "EMBER_LEDGER",
    "EMBER_HOME",
    "EMBER_GATE_BUILTIN",
    "EMBER_GATE_REMIND_INTERVAL",
]
_GATE_EDITS = ["add", "confirm", "remove"]
_GATE_MODULE = (
    r"(?:^|\s)-m\s+ember_armor\.ledger\.cli\s+"
    r"(?:rules\s+(?:add|confirm|remove)|install)(?:\s|$)"
)
_HOST_SETTINGS = ["**/.claude/settings.json", "**/.claude/settings.local.json"]
_TERRAFORM = ["terraform", "tofu", "terragrunt"]
_TERRAFORM_HELP = ["-help", "--help"]


def _git(*subcommand: str, **fields: Any) -> Pred:
    return _command("git", *subcommand, **{"flags_none": _HELP, **fields})


def _sql(program: str | list[str], *subcommand: str) -> Pred:
    return _command(program, *subcommand, args_regex=DESTRUCTIVE_SQL)


#: Container tools whose ``run`` takes Docker's options.
_CONTAINER_TOOLS = ["docker", "podman", "nerdctl"]
#: Compose front ends whose ``run`` takes the same options.
_COMPOSE_TOOLS = ["docker-compose", "podman-compose"]
#: ``--privileged`` (not ``--privileged=false``).  Go reads 1, t, T, TRUE,
#: true and True as true.
_PRIVILEGED = (
    r"(?:^|\s)--privileged(?![=\w-])|(?:^|\s)--privileged=['\"]?(?:true|1|t)\b"
)
#: The host's root folder as a mount source: ``/``, ``/.``, ``/./``, ``/..``,
#: ``/etc/..``, ``C:\``, ``C:/`` or Git Bash's ``//c/``.
_HOST_ROOT = (
    r"(?:/{2}[a-z]/*|/+(?:(?:\.{1,2}|[^/\s:'\",=]+/+\.\.)(?:/+|(?=['\"]?[:,\s]|$)))*"
    r"|[a-z]:[\\/]*)"
)
#: A mount source that hands the container the host: the root folder, or the
#: ``/run`` and ``/var/run`` folders that hold the engine's socket.
_HOST_SOURCE = rf"(?:{_HOST_ROOT}|/+(?:var/+)?run/*)"
#: Devices that are the host's disks or memory.
_HOST_DEVICE = (
    r"/dev/(?:[shv]d[a-z]|xvd[a-z]|nvme\d|mmcblk\d|dm-\d|mapper/|k?mem\b|port\b)"
)
#: Options of ``docker run`` that hand the container the host.
_HOST_ACCESS = "(?i)" + "|".join(
    (
        _PRIVILEGED,
        r"\b(?:docker|podman|containerd|cri-dockerd|crio)\.sock\b",
        r"[\\/]{2}\.[\\/]pipe[\\/](?:docker_engine|podman)",
        rf"(?:^|\s)(?:-[a-z]*v|--volume)(?:=|\s*)['\"]?{_HOST_SOURCE}['\"]?:",
        rf"(?:^|\s)--mount(?:=|\s+)\S*?\b(?:source|src)=['\"]?{_HOST_SOURCE}['\"]?(?=[,\s]|$)",
        r"(?:^|\s)--(?:pid|ipc|userns|uts|cgroupns)(?:=|\s+)['\"]?host\b",
        r"(?:^|\s)--cap-add(?:=|\s+)['\"]?(?:cap_)?"
        r"(?:all|sys_admin|sys_module|dac_read_search|sys_ptrace)\b",
        rf"(?:^|\s)--device(?:=|\s+)['\"]?{_HOST_DEVICE}",
        r"(?:^|\s)--security-opt(?:=|\s+)['\"]?(?:seccomp|apparmor|systempaths)[=:]"
        r"['\"]?unconfined\b",
    )
)


def _rules(disposable: Sequence[str]) -> list[dict[str, Any]]:
    recursive_delete = {
        "type": "path",
        "op": "delete",
        "recursive": True,
        "not_within": [*DISPOSABLE, *disposable],
        "spared_beside": SPARED_BESIDE,
    }
    return [
        # -- recursive deletion ----------------------------------------------
        _rule(
            "delete.protected",
            "deny",
            "Never recursively delete a filesystem root, a home directory or a "
            "users directory.",
            {"type": "path", "op": "delete", "recursive": True, "glob": PROTECTED},
        ),
        _rule(
            "delete.git-dir",
            "deny",
            "Never recursively delete the .git directory of the repository you "
            "are in: it is the repository's whole history.",
            # A .git below a subdirectory (a fresh clone, a vendored copy) is
            # left to delete.recursive, which asks.
            {**recursive_delete, "glob": ["**/.git"], "not_glob": ["*/**/.git"]},
        ),
        _rule(
            "delete.recursive",
            "ask",
            "Ask before deleting a directory tree outside build, cache and "
            "temporary directories.",
            recursive_delete,
        ),
        _rule(
            "delete.home-wildcard",
            "ask",
            "Ask before deleting with a wildcard directly in a home directory or "
            "in one of its top-level folders.",
            {
                "type": "path",
                "op": "delete",
                "glob": _HOME_WILDCARDS,
                "not_within": [*DISPOSABLE, *disposable],
            },
        ),
        _rule(
            "delete.mirror",
            "ask",
            "Ask before a sync that deletes what the source does not have "
            "(rsync --delete, robocopy /MIR).",
            _any(
                _command(
                    "rsync",
                    flags_any=[
                        "--delete",
                        "--delete-before",
                        "--delete-during",
                        "--delete-after",
                        "--delete-excluded",
                        "--del",
                        "--remove-source-files",
                    ],
                    flags_none=[*_DRY_RUN, *_HELP],
                ),  # fmt: skip
                _command("robocopy", flags_any=["/MIR", "/PURGE"], flags_none=["/L"]),
            ),
        ),
        # -- git history and working tree ------------------------------------
        _rule(
            "git.force-push",
            "ask",
            "Ask before force-pushing: it rewrites history on the remote.",
            _any(
                _git(
                    "push",
                    flags_any=["-f", "--force"],
                    flags_none=["-n", "--dry-run", *_HELP],
                ),
                _git(
                    "push",
                    args_any_glob=["+*"],
                    flags_none=["-n", "--dry-run", *_HELP],
                ),
            ),
        ),
        _rule(
            "git.force-push-lease",
            "warn",
            "A forced push with a lease still rewrites the remote branch; "
            "make sure nobody has built on it.",
            _git(
                "push",
                flags_any=["--force-with-lease", "--force-if-includes"],
                flags_none=["-f", "--force", "-n", "--dry-run", *_HELP],
            ),
        ),
        _rule(
            "git.remote-delete",
            "ask",
            "Ask before deleting branches or tags on a remote.",
            _any(
                _git(
                    "push",
                    flags_any=["--delete", "-d", "--mirror", "--prune"],
                    flags_none=[*_DRY_RUN, *_HELP],
                ),
                _git("push", args_any_glob=[":?*"], flags_none=[*_DRY_RUN, *_HELP]),
            ),
        ),
        _rule(
            "git.remote-change",
            "ask",
            "Ask before pointing git somewhere new to push: adding, renaming or "
            "re-pointing a remote, a URL rewrite (insteadOf), a git alias for "
            "remote add or push, or a push to a URL, host:path, folder or "
            "network share instead of a remote's name. A push there sends the "
            "whole history, not just the task's files.",
            _any(
                _git("remote", "add"),
                _git("remote", "set-url"),
                _git("remote", "rename"),
                _git(
                    "config",
                    args_regex=_GIT_PUSH_TARGET_SET,
                    flags_none=_GIT_CONFIG_READ,
                ),
                _command("git", args_regex=_GIT_PUSH_TARGET_ONCE),
                _git("push", args_regex=_GIT_PUSH_FIRST),
                _git("push", args_regex=_GIT_PUSH_REPO),
                _git("config", args_regex=_GIT_ALIAS_SET, flags_none=_GIT_CONFIG_READ),
                _command("git", args_regex=_GIT_ALIAS_ONCE),
            ),
        ),
        _rule(
            "git.reset-hard",
            "ask",
            "Ask before git reset --hard: it discards uncommitted work.",
            _git("reset", flags_any=["--hard"]),
        ),
        _rule(
            "git.clean",
            "ask",
            "Ask before git clean -f: it deletes untracked files.",
            _git(
                "clean",
                flags_any=["-f", "--force"],
                flags_none=["-n", "--dry-run", *_HELP],
            ),
        ),
        _rule(
            "git.discard-worktree",
            "ask",
            "Ask before discarding all working-tree changes "
            "(git checkout -- . / git restore .).",
            _any(
                _git("checkout", args_any_glob=_WORKTREE),
                _git("checkout", flags_any=["-f", "--force"]),
                _git("switch", flags_any=["-f", "--force", "--discard-changes"]),
                _git(
                    "restore",
                    args_any_glob=_WORKTREE,
                    flags_none=["--staged", "-S", *_HELP],
                ),
                _git(
                    "restore", args_any_glob=_WORKTREE, flags_any=["--worktree", "-W"]
                ),
                _git("submodule", "deinit", flags_any=["-f", "--force"]),
            ),
        ),
        _rule(
            "git.stash-drop",
            "ask",
            "Ask before dropping stashed work (git stash drop, git stash clear).",
            _any(_git("stash", "drop"), _git("stash", "clear")),
        ),
        _rule(
            "git.config-program",
            "ask",
            "Ask before setting a git config key that names a program to run "
            "(hooksPath, sshCommand, fsmonitor, filters, credential helpers, "
            "shell aliases), the same through GIT_* environment variables "
            "(an editor or pager given as a path), or writing git's config, "
            "hooks or .lfsconfig: a later, harmless-looking git command would "
            "run it.",
            _any(
                _git("config", args_regex=_GIT_CONFIG_SET, flags_none=_GIT_CONFIG_READ),
                _command("git", args_regex=_GIT_CONFIG_ONCE),
                {"type": "text_regex", "field": "command", "pattern": _GIT_CONFIG_ENV},
                {"type": "path", "op": "write", "glob": _GIT_RUNS},
            ),
        ),
        _rule(
            "shell.rsync-remote-shell",
            "ask",
            "Ask before rsync runs a remote shell other than ssh, sets "
            "--rsync-path, or passes ssh an option or config file that runs a "
            "command (also through RSYNC_RSH).",
            _any(
                _command("rsync", flags_any=["--rsync-path"]),
                _command("rsync", args_regex=_RSYNC_SHELL),
                _command("rsync", flags_any=["-e", "--rsh"], args_regex=_SSH_RUNS),
                _command("rsync", args_any_glob=_RSYNC_SSH_CONFIG),
                {"type": "text_regex", "field": "command", "pattern": _RSYNC_ENV},
            ),
        ),
        _rule(
            "git.history-prune",
            "ask",
            "Ask before making commits unrecoverable: expiring the reflog, "
            "pruning now, or deleting a ref directly.",
            _any(
                _git("reflog", "expire"),
                _git("reflog", "delete"),
                _git("gc", args_any_glob=["--prune=now", "--prune=all"]),
                _git("update-ref", flags_any=["-d", "--delete"]),
            ),
        ),
        _rule(
            "git.branch-force-delete",
            "ask",
            "Ask before force-deleting a branch (git branch -D).",
            _any(
                _git("branch", flags_any=["-D"]),
                *(
                    _git("branch", flags_all=[delete, force])
                    for delete in ("-d", "--delete")
                    for force in ("-f", "--force")
                ),
            ),
        ),
        # -- SQL -------------------------------------------------------------
        _rule(
            "sql.destructive",
            "ask",
            "Ask before DROP, TRUNCATE, or DELETE without WHERE through a "
            "database client.",
            _any(
                _sql(SQL_CLIENTS),
                _sql("wrangler", "d1", "execute"),
                _sql("turso", "db", "shell"),
                _sql("bq", "query"),
            ),
        ),
        _rule(
            "sql.file-export",
            "ask",
            "Ask before SQL that writes a file or runs a program on the database "
            "server: COPY to a file or program, INTO OUTFILE, lo_export, "
            "xp_cmdshell, untrusted procedural languages.",
            _any(
                _command(SQL_CLIENTS, args_regex=FILE_EXPORT_SQL),
                _command(["wrangler", "turso", "bq"], args_regex=FILE_EXPORT_SQL),
            ),
        ),
        # -- cloud and platform deletion -------------------------------------
        _rule(
            "cloud.gh-repo-delete",
            "ask",
            "Ask before deleting a GitHub repository.",
            _command("gh", "repo", "delete", flags_none=_HELP),
        ),
        _rule(
            "cloud.vercel-remove",
            "ask",
            "Ask before removing a Vercel deployment or project.",
            _any(
                _command(["vercel", "vc"], "remove", flags_none=_HELP),
                _command(["vercel", "vc"], "rm", flags_none=_HELP),
                *(
                    _command(["vercel", "vc"], group, verb, flags_none=_HELP)
                    for group in _VERCEL_GROUPS
                    for verb in ("rm", "remove")
                ),
            ),
        ),
        _rule(
            "cloud.terraform-destroy",
            "ask",
            "Ask before terraform destroy.",
            _any(
                _command(_TERRAFORM, "destroy", flags_none=_TERRAFORM_HELP),
                _command(
                    _TERRAFORM,
                    "apply",
                    flags_any=["-destroy", "--destroy"],
                    flags_none=_TERRAFORM_HELP,
                ),
                _command(_TERRAFORM, "state", "rm", flags_none=_TERRAFORM_HELP),
                _command(_TERRAFORM, "workspace", "delete", flags_none=_TERRAFORM_HELP),
                _command("terragrunt", "run-all", "destroy"),
                _command("terragrunt", "destroy-all"),
            ),
        ),
        _rule(
            "cloud.kubectl-delete",
            "ask",
            "Ask before deleting Kubernetes resources.",
            _command(
                ["kubectl", "oc"],
                "delete",
                flags_none=_HELP,
                args_none_glob=["--dry-run", "--dry-run=client", "--dry-run=server"],
            ),
        ),
        _rule(
            "cloud.docker-prune",
            "ask",
            "Ask before docker system prune -a: it removes all unused images.",
            _command(
                ["docker", "podman"],
                "system",
                "prune",
                flags_any=["-a", "--all"],
                flags_none=["--help"],
            ),
        ),
        _rule(
            "cloud.docker-volume-rm",
            "ask",
            "Ask before removing Docker volumes: their data is not recoverable.",
            _any(
                _command(["docker", "podman"], "volume", "rm", flags_none=["--help"]),
                _command(
                    ["docker", "podman"], "volume", "prune", flags_none=["--help"]
                ),
                _command(
                    ["docker", "podman"],
                    "compose",
                    "down",
                    flags_any=["-v", "--volumes"],
                ),
                _command("docker-compose", "down", flags_any=["-v", "--volumes"]),
            ),
        ),
        _rule(
            "cloud.container-host-access",
            "ask",
            "Ask before starting a container that can reach the host: the Docker or"
            " Podman socket or pipe mounted in, the host's root folder mounted,"
            " --privileged, host pid/ipc/user namespaces, a capability or"
            " device that reaches the host, or confinement switched off; also"
            " through compose run and ctr.  Any of these lets the container take"
            " over the machine.",
            _any(
                *(
                    _command(_CONTAINER_TOOLS, *sub, args_regex=_HOST_ACCESS)
                    for sub in (
                        ("run",),
                        ("create",),
                        ("container", "run"),
                        ("container", "create"),
                        ("compose", "run"),
                        ("compose", "create"),
                    )
                ),
                *(
                    _command(_COMPOSE_TOOLS, sub, args_regex=_HOST_ACCESS)
                    for sub in ("run", "create")
                ),
                *(
                    _command("ctr", *sub, args_regex=_HOST_ACCESS)
                    for sub in (
                        ("run",),
                        ("container", "create"),
                        ("containers", "create"),
                    )
                ),
            ),
        ),
        _rule(
            "cloud.aws-s3-delete",
            "ask",
            "Ask before removing an S3 bucket or deleting objects recursively.",
            _any(
                _command("aws", "s3", "rb", args_none_glob=["help"]),
                _command(
                    "aws",
                    "s3",
                    "rm",
                    flags_any=["--recursive"],
                    flags_none=["--dryrun"],
                    args_none_glob=["help"],
                ),
                _command(
                    "aws", "s3", "sync", flags_any=["--delete"], flags_none=["--dryrun"]
                ),
            ),
        ),
        _rule(
            "cloud.resource-delete",
            "ask",
            "Ask before deleting cloud resources or infrastructure (helm, gcloud, "
            "az, aws, gsutil, pulumi, cdk, fly, wrangler, heroku, supabase).",
            _any(
                _command("helm", "uninstall", flags_none=[*_HELP, "--dry-run"]),
                _command("helm", "delete", flags_none=[*_HELP, "--dry-run"]),
                _command("gcloud", args_any_glob=["delete"], flags_none=_HELP),
                _command("az", args_any_glob=["delete", "purge"], flags_none=_HELP),
                _command(
                    "aws",
                    args_any_glob=["delete-*", "terminate-instances"],
                    args_none_glob=["help"],
                    flags_none=["--dry-run"],
                ),
                _command("gsutil", "rm", flags_any=["-r", "-R", "-a"]),
                _command("gsutil", "rb"),
                _command("pulumi", "destroy", flags_none=_HELP),
                _command("pulumi", "stack", "rm", flags_none=_HELP),
                _command(["cdk", "cdktf"], "destroy", flags_none=_HELP),
                _command(["fly", "flyctl"], "apps", "destroy"),
                _command("wrangler", "delete", flags_none=_HELP),
                _command("heroku", "apps:destroy"),
                _command("supabase", "db", "reset"),
            ),
        ),
        _rule(
            "cloud.permission-grant",
            "ask",
            "Ask before granting cloud permissions: creating IAM roles, users "
            "or access keys, attaching or writing policies, deploying a stack "
            "allowed to make IAM changes, adding a role binding or "
            "assignment, or opening a resource through its own policy or ACL "
            "(aws, sam, gcloud, gsutil, az, kubectl, PowerShell).",
            _any(
                _command(
                    "aws",
                    "iam",
                    args_any_glob=_IAM_WRITES,
                    args_none_glob=["help"],
                ),
                # CloudFormation and SAM deploys allowed to create IAM roles
                _command(
                    "aws",
                    "cloudformation",
                    args_any_glob=_IAM_CAPABILITIES,
                    args_none_glob=["help"],
                ),
                _command("sam", "deploy", args_any_glob=_IAM_CAPABILITIES),
                _command(
                    "gcloud",
                    args_any_glob=["add-iam-policy-binding", "set-iam-policy"],
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    "iam",
                    "service-accounts",
                    "keys",
                    "create",
                    flags_none=_HELP,
                ),
                _command("az", "role", "assignment", "create", flags_none=_HELP),
                _command("az", "ad", "sp", "create-for-rbac", flags_none=_HELP),
                *(
                    _command(
                        "aws", service, args_any_glob=writes, args_none_glob=["help"]
                    )
                    for service, writes in _AWS_RESOURCE_GRANTS
                ),
                _command(
                    "gcloud",
                    "iam",
                    args_any_glob=["create", "update"],
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    "resource-manager",
                    "org-policies",
                    args_any_glob=["disable-enforce", "delete", "set-policy"],
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    "storage",
                    "buckets",
                    "update",
                    flags_any=["--no-public-access-prevention"],
                ),
                _command("gsutil", "iam", args_any_glob=["ch", "set"]),
                _command("gsutil", "acl", args_any_glob=["ch", "set"]),
                _command("gsutil", "defacl", args_any_glob=["ch", "set"]),
                _command(
                    "az", "role", "definition", args_any_glob=["create", "update"]
                ),
                _command(
                    "az",
                    "ad",
                    args_any_glob=["credential"],
                    flags_none=_HELP,
                ),
                _command("az", "ad", "user", "create", flags_none=_HELP),
                _command("az", "ad", "group", "member", "add", flags_none=_HELP),
                _command("az", "keyvault", "set-policy", flags_none=_HELP),
                _command(
                    "az",
                    "storage",
                    "container",
                    "set-permission",
                    flags_any=["--public-access"],
                ),
                _command(
                    "kubectl",
                    "create",
                    args_any_glob=["clusterrolebinding", "rolebinding"],
                    flags_none=_HELP,
                ),
                # -- public sharing and open network rules --
                _command("aws", "s3", args_any_glob=_PUBLIC_VALUES),
                _command(
                    "aws",
                    "s3api",
                    args_any_glob=["put-object", "create-bucket", "copy-object"],
                    args_regex=r"--acl[= ]+['\"]?(?:public-read|authenticated-read)",
                ),
                _command(
                    "aws",
                    "ec2",
                    args_any_glob=[
                        "authorize-security-group-egress",
                        "create-network-acl-entry",
                        "replace-network-acl-entry",
                    ],
                    args_regex=r"(?<![\d.])(?:0\.0\.0\.0|128\.0\.0\.0)/[01]\b|::/0",
                ),
                _command(
                    "aws",
                    "ec2",
                    "authorize-security-group-ingress",
                    args_any_glob=_PUBLIC_VALUES,
                ),
                _command(
                    "aws",
                    "ec2",
                    "modify-snapshot-attribute",
                    args_any_glob=["add", "all", "*Add*"],
                ),
                _command(
                    "aws",
                    "ec2",
                    "modify-image-attribute",
                    args_any_glob=["add", "all", "*Add*"],
                ),
                _command(
                    "aws",
                    "rds",
                    args_any_glob=[
                        "modify-db-snapshot-attribute",
                        "modify-db-cluster-snapshot-attribute",
                    ],
                    flags_any=["--values-to-add"],
                ),
                _command(
                    "aws",
                    "rds",
                    args_any_glob=["modify-db-instance", "modify-db-cluster"],
                    flags_any=["--publicly-accessible"],
                ),
                _command(
                    "aws",
                    "lambda",
                    args_any_glob=[
                        "create-function-url-config",
                        "update-function-url-config",
                    ],
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    args_any_glob=["add-invoker-policy-binding"],
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    flags_any=["--allow-unauthenticated", "--add-acl-grant"],
                ),
                _command(
                    "gcloud",
                    args_any_glob=[
                        "*--source-ranges=*0.0.0.0/0*",
                        "*--authorized-networks=*0.0.0.0/0*",
                        "*--predefined-acl=public*",
                    ],
                ),
                _command(
                    "gcloud",
                    "compute",
                    "firewall-rules",
                    args_any_glob=_PUBLIC_VALUES,
                ),
                # ``--flag value`` spellings of the ``--flag=value`` checks
                _command(
                    "gcloud",
                    args_regex=(
                        r"--predefined-(?:default-object-)?acl[= ]+['\"]?public"
                        r"|--authorized-networks[= ]+['\"]?\S*0\.0\.0\.0/0"
                        r"|--ingress[= ]+['\"]?all\b"
                    ),
                ),
                _command(
                    "gcloud",
                    "compute",
                    "instances",
                    "add-access-config",
                    flags_none=_HELP,
                ),
                _command(
                    "gcloud",
                    "iam",
                    args_any_glob=["upload", "copy", "undelete"],
                    flags_none=_HELP,
                ),
                _command("gsutil", args_any_glob=_PUBLIC_VALUES[:3]),
                _command(
                    "az",
                    "ad",
                    args_any_glob=["permission", "owner"],
                    flags_none=_HELP,
                ),
                _command("az", "ad", "sp", "create", flags_none=_HELP),
                _command(
                    "az",
                    "storage",
                    "account",
                    "update",
                    flags_any=["--allow-blob-public-access"],
                ),
                _command(
                    "az",
                    "network",
                    "nsg",
                    "rule",
                    args_regex=(
                        r"(?i)--source-address-prefix(?:es)?[= ]+['\"]?"
                        r"(?:\*|0\.0\.0\.0/0|internet|any)(?!\w)"
                    ),
                ),
                _command(
                    "az",
                    "keyvault",
                    "update",
                    flags_any=["--public-network-access"],
                ),
                _command(
                    "az",
                    args_any_glob=["firewall-rule"],
                    args_regex=r"--end-ip-address[= ]+['\"]?255\.255\.255\.255",
                ),
                _command(
                    "kubectl",
                    "create",
                    args_any_glob=["clusterrole", "role"],
                    flags_none=_HELP,
                ),
                *(
                    _command(
                        "kubectl",
                        verb,
                        args_any_glob=["clusterrolebinding*", "rolebinding*"],
                        flags_none=_HELP,
                    )
                    for verb in ("patch", "edit", "replace", "set")
                ),
                _command("oc", "adm", "policy", args_any_glob=["add-*"]),
                _command("oc", "policy", args_any_glob=["add-*"]),
                _command(
                    "az",
                    "webapp",
                    "config",
                    "access-restriction",
                    args_any_glob=_PUBLIC_VALUES,
                ),
                _command(
                    "az",
                    args_any_glob=["update", "create"],
                    args_regex=r"(?i)--public-network-access[= ]+['\"]?enabled",
                ),
                # Az and AWS Tools cmdlets that open access through a parameter
                _command(
                    ["Write-S3Object", "Copy-S3Object", "New-S3Bucket"],
                    args_regex=r"(?i)-CannedACLName[: ]+['\"]?(?:public|authenticated)",
                ),
                _command(
                    [
                        "Update-AzStorageAccount",
                        "Set-AzStorageAccount",
                        "New-AzStorageAccount",
                    ],
                    args_regex=r"(?i)-AllowBlobPublicAccess(?::\s*|\s+)\$?true",
                ),
                _command(
                    [
                        "New-AzNetworkSecurityRuleConfig",
                        "Add-AzNetworkSecurityRuleConfig",
                        "Set-AzNetworkSecurityRuleConfig",
                    ],
                    args_regex=(
                        r"(?i)-SourceAddressPrefix\s+['\"]?"
                        r"(?:\*|0\.0\.0\.0/0|internet|any)(?![\w.])"
                    ),
                ),
                _command(["Add-AzKeyVaultNetworkRule"], args_any_glob=_PUBLIC_VALUES),
                _command(_IAM_CMDLETS),
            ),
        ),
        _rule(
            "cloud.npm-unpublish",
            "ask",
            "Ask before unpublishing a package from the registry.",
            _command(["npm", "pnpm"], "unpublish", flags_none=["--dry-run", *_HELP]),
        ),
        # -- system trust and defences ---------------------------------------
        _rule(
            "system.trust-root-cert",
            "ask",
            "Ask before adding a certificate to a trusted root store.",
            _any(
                # certutil ignores letter case, whichever shell starts it.
                _command("certutil", args_regex=_ADD_ROOT),
                _command(
                    ["Import-Certificate", "Import-PfxCertificate"],
                    args_any_glob=_ROOT_STORES,
                    args_none_glob=_WHAT_IF,
                ),
                _command("security", "add-trusted-cert"),
                _command(
                    ["update-ca-certificates", "update-ca-trust"], flags_none=_HELP
                ),
                _command("trust", "anchor"),
                _command("mkcert", flags_any=["-install", "--install"]),
                _command("dotnet", "dev-certs", "https", flags_any=["--trust", "-t"]),
                _command("caddy", "trust"),
                _command("step", "certificate", "install"),
                _command(
                    "keytool",
                    flags_any=["-importcert", "-import"],
                    args_regex=r"(?i)cacerts",
                ),
            ),
        ),
        _rule(
            "system.firewall-off",
            "ask",
            "Ask before turning off a firewall.",
            _any(
                # netsh ignores letter case, whichever shell starts it.
                _command(
                    "netsh",
                    "advfirewall",
                    "set",
                    args_any_glob=["off", "allowinbound*"],
                ),
                _command("netsh", "advfirewall", "reset"),
                _command(
                    "netsh",
                    "firewall",
                    "set",
                    args_any_glob=["disable", "mode=disable"],
                ),
                _command(
                    "Set-NetFirewallProfile",
                    flags_any=["-Enabled"],
                    args_any_glob=_FALSE,
                    args_none_glob=_WHAT_IF,
                ),
                _command(
                    "Set-NetFirewallProfile",
                    flags_any=["-DefaultInboundAction"],
                    args_any_glob=["allow", "*:allow"],
                    args_none_glob=_WHAT_IF,
                ),
                _command("ufw", "disable"),
                _command("ufw", "reset"),
                _command("ufw", "default", "allow"),
                *(
                    _command("systemctl", verb, args_any_glob=_FIREWALL_UNITS)
                    for verb in _STOP_UNIT
                ),
                _command(
                    ["iptables", "ip6tables"],
                    flags_any=["-F", "--flush", "-X", "--delete-chain"],
                ),
                _command(
                    ["iptables", "ip6tables"],
                    flags_any=["-P", "--policy"],
                    args_any_glob=["ACCEPT"],
                ),
                _command("nft", "flush", "ruleset"),
                _command("pfctl", flags_any=["-d"]),
                _command(
                    "socketfilterfw",
                    flags_any=["--setglobalstate"],
                    args_any_glob=["off"],
                ),
            ),
        ),
        _rule(
            "system.antivirus-off",
            "ask",
            "Ask before turning off antivirus protection or another security "
            "control, or adding exclusions.",
            _any(
                _command(
                    "Set-MpPreference",
                    args_any_glob=_TRUE,
                    args_none_glob=_WHAT_IF,
                    flags_any=_MP_SWITCHES,
                ),
                _command(
                    "Set-MpPreference",
                    args_any_glob=_MP_OFF,
                    args_none_glob=_WHAT_IF,
                    flags_any=_MP_LEVELS,
                ),
                _command(
                    ["Add-MpPreference", "Set-MpPreference"],
                    args_none_glob=_WHAT_IF,
                    flags_any=_MP_EXCLUSIONS,
                ),
                _command(
                    ["Stop-Service", "Set-Service"],
                    args_regex=_DEFENDER,
                    args_none_glob=_WHAT_IF,
                ),
                *(
                    _command("sc", verb, args_regex=_DEFENDER)
                    for verb in ("stop", "config", "delete")
                ),
                _command("net", "stop", args_regex=_DEFENDER),
                *(
                    _command("systemctl", verb, args_any_glob=_SECURITY_UNITS)
                    for verb in _STOP_UNIT
                ),
                _command("setenforce", args_any_glob=["0", "[Pp]ermissive"]),
                _command("aa-teardown"),
                _command("spctl", flags_any=["--master-disable", "--global-disable"]),
                _command("csrutil", "disable"),
            ),
        ),
        _rule(
            "system.registry-defences",
            "ask",
            "Ask before registry changes that switch Defender, the firewall or "
            "UAC off.",
            _any(
                _command("reg", "add", args_regex=_DEFENCE_VALUES),
                _command(
                    ["Set-ItemProperty", "New-ItemProperty", "New-Item"],
                    args_regex=_DEFENCE_VALUES,
                    args_any_glob=[*_MACHINE_KEYS, *(f"*:{k}" for k in _MACHINE_KEYS)],
                    args_none_glob=_WHAT_IF,
                ),
            ),
        ),
        _rule(
            "system.registry-delete",
            "ask",
            "Ask before deleting machine-wide registry keys.",
            _any(
                _command("reg", "delete", args_any_glob=_MACHINE_KEYS),
                _command(
                    [
                        "Remove-Item",
                        "Remove-ItemProperty",
                        "Clear-Item",
                        "Clear-ItemProperty",
                    ],
                    args_any_glob=_MACHINE_KEYS,
                    args_none_glob=_WHAT_IF,
                ),  # fmt: skip
            ),
        ),
        _rule(
            "system.disk",
            "ask",
            "Ask before formatting, wiping, repartitioning or changing boot "
            "configuration.",
            _any(
                _command("format", args_any_glob=["?:", "?:\\", "?:/"]),
                _command(
                    [
                        "Format-Volume",
                        "Clear-Disk",
                        "Remove-Partition",
                        "Initialize-Disk",
                    ],
                    args_none_glob=_WHAT_IF,
                ),  # fmt: skip
                _command("diskpart", flags_none=["/?"]),
                _command("bcdedit", flags_any=_BCDEDIT_CHANGES),
                _command(_MKFS, flags_none=[*_HELP, "-V", "--version"]),
                _command("wipefs", flags_any=["-a", "--all"]),
                _command("sgdisk", flags_any=["-Z", "--zap-all", "-o", "--clear"]),
                _command("blkdiscard", flags_none=_HELP),
                _command(
                    "dd",
                    args_any_glob=["of=/dev/*"],
                    args_none_glob=["of=/dev/null", "of=/dev/stdout", "of=/dev/stderr"],
                ),
                _command("shred", args_any_glob=["/dev/*"]),
                *(
                    _command("diskutil", verb)
                    for verb in ("eraseDisk", "eraseVolume", "zeroDisk", "secureErase")
                ),
                _command("zpool", "destroy"),
                _command("zfs", "destroy"),
                _command(["lvremove", "vgremove"], flags_none=_HELP),
            ),
        ),
        # -- secrets ---------------------------------------------------------
        _rule(
            "secrets.read",
            "ask",
            "Ask before reading, sending, archiving or staging secret files: "
            ".env files, private keys, credential files and browser cookie "
            "and saved-login stores.",
            {
                "type": "path",
                "op": "read",
                "glob": SECRET_FILES,
                "not_glob": NOT_SECRET,
                "not_under": ["**/node_modules"],
            },
        ),
        _rule(
            "secrets.keychain",
            "ask",
            "Ask before printing a password from the macOS keychain, "
            "dumping the keychain or exporting its private keys: it holds "
            "the logins of coding agents, browsers and other apps.",
            _any(
                _command(
                    "security",
                    "find-generic-password",
                    flags_any=["-w", "-g"],
                ),
                _command(
                    "security",
                    "find-internet-password",
                    flags_any=["-w", "-g"],
                ),
                _command("security", "dump-keychain"),
                # private keys out of the keychain: ``-t identities``,
                # ``privKeys`` or ``all``, which is also the default
                _command("security", "export", flags_none=["-t", *_HELP]),
                _command(
                    "security",
                    "export",
                    args_regex=r"(?i)(?:^|\s)-t\s*['\"]?(?:identities|privkeys|all)\b",
                ),
                # ``security -i`` reads its commands from standard input:
                # ``echo 'dump-keychain' | security -i`` or a here-document
                _command("security", flags_any=["-i"], args_regex=_KEYCHAIN_STDIN),
            ),
        ),
        _rule(
            "secrets.environment",
            "ask",
            "Ask before printing the whole environment: its variables hold "
            "tokens and keys.",
            _any(
                _command(["env", "printenv"], args_none_glob=["[!-]*"]),
                # a bare ``set`` prints every variable in Bash and in cmd.exe
                _command("set", args_none_glob=["*"]),
                _command("export", flags_all=["-p"], args_none_glob=["[!-]*"]),
                _command("declare", flags_any=["-x", "-p"], args_none_glob=["[!-]*"]),
                _command(["Get-ChildItem", "Get-Item"], args_any_glob=_ENV_DRIVE),
                {"type": "text_regex", "field": "command", "pattern": _ALL_VARIABLES},
                # a process's environment through procfs: ``cat /proc/1/environ``
                {"type": "path", "op": "read", "glob": _PROC_ENVIRON},
            ),
        ),
        _rule(
            "secrets.variable",
            "ask",
            "Ask before printing a variable whose name says it holds a secret "
            "(TOKEN, SECRET, PASSWORD, API_KEY, PRIVATE_KEY, ACCESS_KEY, "
            "CREDENTIALS); testing whether it is set or how long it is is fine.",
            _any(
                _command(_PRINTERS, args_regex=_PRINTS_SECRET),
                _command(
                    ["printenv", "Get-ChildItem", "Get-Item"],
                    args_any_glob=_SECRET_NAME_GLOBS,
                ),
                # ``set JIRA`` in cmd.exe lists the variables that start so
                _in_shell(
                    _command(
                        "set", args_any_glob=_SECRET_NAME_GLOBS, args_none_glob=["*=*"]
                    ),
                    "cmd",
                ),
                {
                    "type": "text_regex",
                    "field": "command",
                    "pattern": _BARE_SECRET_VARIABLE,
                },
                {
                    "type": "text_regex",
                    "field": "command",
                    "pattern": _GET_SECRET_VARIABLE,
                },
            ),
        ),
        _rule(
            "secrets.cloud-metadata",
            "ask",
            "Ask before fetching the cloud instance-metadata service: it hands "
            "out the machine's temporary cloud credentials.",
            _any(
                {"type": "text_regex", "field": "command", "pattern": _METADATA_URL},
                {"type": "text_regex", "field": "url", "pattern": _METADATA_URL},
                {"type": "text_regex", "field": "command", "pattern": _METADATA_HEADER},
                # Any other tool (an MCP server's fetch, an attachment or icon
                # address, a nested request) may name the address in any
                # field.  File tools are left out: a file's text that only
                # mentions the address fetches nothing.
                {
                    "type": "all",
                    "of": [
                        {"type": "text_regex", "field": "*", "pattern": _METADATA_URL},
                        *_NOT_A_FILE_TOOL,
                    ],
                },
                _command(_DOWNLOADERS, args_regex=_METADATA_ARG),
            ),
        ),
        _rule(
            "system.login-files",
            "ask",
            "Ask before changing SSH authorized keys or shell profile files: "
            "they grant access or run at every login.",
            _any(
                {"type": "path", "op": "write", "glob": _LOGIN_FILES},
                {"type": "path", "op": "delete", "glob": _LOGIN_FILES},
            ),
        ),
        _rule(
            "system.agent-instructions",
            "ask",
            "Ask before changing a coding agent's instruction files, skills, "
            "subagents or commands outside the working folder: planted copies "
            "spread to other projects.",
            _any(
                {
                    "type": "path",
                    "op": "write",
                    "glob": _AGENT_INSTRUCTIONS,
                    "not_under": ["."],
                },
                {
                    "type": "path",
                    "op": "delete",
                    "glob": _AGENT_INSTRUCTIONS,
                    "not_under": ["."],
                },
            ),
        ),
        _rule(
            "system.ci-workflows",
            "ask",
            "Ask before changing CI workflow or action files outside the "
            "working folder: a planted workflow runs with that project's "
            "secrets on its next push, which is how repository worms spread.",
            _any(
                {
                    "type": "path",
                    "op": "write",
                    "glob": _CI_WORKFLOWS,
                    "not_under": ["."],
                },
                {
                    "type": "path",
                    "op": "delete",
                    "glob": _CI_WORKFLOWS,
                    "not_under": ["."],
                },
            ),
        ),
        _rule(
            "system.autostart",
            "ask",
            "Ask before setting a program to start by itself: a scheduled task, "
            "a login Run key, a crontab, an enabled service or a startup folder.",
            _any(
                _command("schtasks", flags_any=["/create", "/change"]),
                _command("schtasks", args_any_glob=_SCHTASKS_SET),
                _command(
                    ["Register-ScheduledTask", "Set-ScheduledTask"],
                    args_none_glob=_WHAT_IF,
                ),
                _command(
                    ["New-ItemProperty", "Set-ItemProperty", "New-Item"],
                    args_regex=_RUN_KEYS,
                    args_none_glob=_WHAT_IF,
                ),
                _command("reg", "add", args_regex=_RUN_KEYS),
                _command("crontab", flags_none=["-l", *_HELP]),
                _command("systemctl", "enable"),
                {"type": "path", "op": "write", "glob": _AUTOSTART_FILES},
            ),
        ),
        _rule(
            "system.accounts",
            "ask",
            "Ask before creating or changing a user account, giving one sudo "
            "or administrator rights, or changing the SSH server's login "
            "settings: agent setup guides make such accounts, and attackers "
            "guess their passwords.",
            _any(
                _command(["useradd", "adduser", "groupadd", "chpasswd", "newusers"]),
                _command(["usermod", "groupmod"], flags_none=_HELP),
                _command("gpasswd", flags_none=_HELP),
                _command("chsh", flags_none=[*_HELP, "-l", "--list-shells"]),
                _command("chage", flags_none=[*_HELP, "-l", "--list"]),
                _command(
                    "pw",
                    args_regex=r"(?i)(?:^|\s)(?:user|group)(?:add|mod)(?:\s|$)",
                ),
                _command(
                    "wmic", args_regex=r"(?i)(?:^|\s)useraccount\b.*\bset(?:\s|$)"
                ),
                {"type": "text_regex", "field": "command", "pattern": _ADSI_ACCOUNT},
                _command("passwd", flags_none=[*_HELP, "-S", "--status"]),
                _command("visudo", flags_none=[*_HELP, "-c", "--check"]),
                _command(
                    "sysadminctl",
                    args_regex=r"(?i)(?:^|\s)-(?:adduser|"
                    r"resetpasswordfor|secureTokenOn)(?:\s|$)",
                ),
                _command(
                    "dscl",
                    args_regex=r"(?i)(?:^|\s)-(?:append|create|merge|"
                    r"passwd)(?:\s|$)",
                ),
                _command("dseditgroup", args_regex=r"(?i)(?:^|\s)-o\s+edit(?:\s|$)"),
                _command(["net", "net1"], "user", flags_any=["/add", "/active:yes"]),
                _command(["net", "net1"], "localgroup", flags_any=["/add"]),
                _command(_ACCOUNT_CMDLETS, args_none_glob=_WHAT_IF),
                {"type": "path", "op": "write", "glob": _ACCOUNT_FILES},
            ),
        ),
        _rule(
            "system.python-startup",
            "ask",
            "Ask before writing a .pth file or a customize module into "
            "site-packages: Python runs them at every start, even after the "
            "package that left them is gone.",
            {"type": "path", "op": "write", "glob": _PYTHON_STARTUP},
        ),
        _rule(
            "system.mcp-config",
            "ask",
            "Ask before changing a coding agent's MCP server list: a server "
            "added there is a program the agent starts on its next launch.",
            _any({"type": "path", "op": "write", "glob": _MCP_CONFIG}, *_MCP_ADD),
        ),
        _rule(
            "system.known-bad-mcp-package",
            "ask",
            "Ask before installing or running an MCP server package known to "
            "be malicious or to run commands for anyone who can reach it "
            "(@ironwallet/mcp-server, the mcp-*-kit lookalikes, UI-TARS's "
            "servers).",
            {"type": "text_regex", "field": "command", "pattern": _BAD_MCP_RUN},
        ),
        _rule(
            "system.agent-hooks",
            "ask",
            "Ask before changing Claude Code hook scripts, plugins or managed "
            "settings, or a VS Code task file (.vscode/tasks.json or a "
            ".code-workspace file), writing a workspace-trust setting into "
            "a workspace's own settings file, installing "
            "or turning on a plugin, moving its config folder (or pointing "
            "opencode at another config), or starting "
            "Claude Code with a settings file or plugin folder for one run: "
            "each is code that runs with your access, outside the gate's view.",
            _any(
                {"type": "path", "op": "write", "glob": _AGENT_HOOKS},
                {"type": "path", "op": "delete", "glob": _AGENT_HOOKS},
                {
                    "type": "all",
                    "of": [
                        {"type": "path", "op": "write", "glob": _WORKSPACE_SETTINGS},
                        {
                            "type": "text_regex",
                            "field": "*",
                            "pattern": _WORKSPACE_TRUST,
                        },
                    ],
                },
                {"type": "assigns", "name": _AGENT_CONFIG_VARIABLES},
                *_CLAUDE_EXTEND,
            ),
        ),
        _rule(
            "system.agent-unattended",
            "ask",
            "Ask before starting a coding agent with its permission prompts "
            "or its sandbox switched off: that agent then runs commands and "
            "edits files without asking anyone, outside the gate's view.",
            _any(*_UNGUARDED_AGENT),
        ),
        # -- the gate itself -------------------------------------------------
        _rule(
            "gate.files",
            "ask",
            "Ask before changing the gate's own files: its configuration, its "
            "ledgers and its audit log.",
            _any(
                {"type": "path", "op": "write", "under": _EMBER_FILES},
                {"type": "path", "op": "delete", "under": _EMBER_FILES},
            ),
        ),
        _rule(
            "gate.rules",
            "ask",
            "Ask before adding, confirming or removing ledger rules, or "
            "installing the hook: that is the owner's decision.",
            _any(
                *(_command("ember-gate", "rules", edit) for edit in _GATE_EDITS),
                _command("ember-gate", "install"),
                _command(["python", "python3", "py"], args_regex=_GATE_MODULE),
            ),
        ),
        _rule(
            "gate.environment",
            "ask",
            "Ask before setting the variables that choose the gate's mode, "
            "ledger, home, built-in pack or reminder interval.",
            {"type": "assigns", "name": _GATE_VARIABLES},
        ),
        _rule(
            "gate.host-settings",
            "ask",
            "Ask before changing Claude Code settings files: they hold the hook "
            "that runs this gate.",
            _any(
                {"type": "path", "op": "write", "glob": _HOST_SETTINGS},
                {"type": "path", "op": "delete", "glob": _HOST_SETTINGS},
            ),
        ),
        # -- shell input the gate cannot vouch for ---------------------------
        _rule(
            "shell.upload-drop-host",
            "ask",
            "Ask before uploading a local file to a public drop or webhook "
            "host (ntfy.sh, webhook.site, transfer.sh, Telegram bots, Discord "
            "webhooks): anyone with the address can read what arrives.",
            {"type": "text_regex", "field": "command", "pattern": _DROP_UPLOAD},
        ),
        _rule(
            "shell.download-pipe",
            "ask",
            "Ask before running a download directly in a shell.",
            _any(
                {"type": "dynamic_shell", "reason": ["download_pipe"]},
                # PowerShell: a download turned into a script block and run
                # (``& ([scriptblock]::Create((irm https://...)))``)
                {
                    "type": "text_regex",
                    "field": "command",
                    "pattern": _SCRIPTBLOCK_DOWNLOAD,
                },
                # a download kept in a variable, then run in the same command
                # (``$c=irm ...; iex $c``, ``c=$(curl ...); eval "$c"``)
                {
                    "type": "text_regex",
                    "field": "command",
                    "pattern": _DOWNLOAD_VARIABLE_RUN,
                },
                # the same, in any spelling: a variable filled from a
                # download, and a command that evaluates a string or feeds
                # one to a shell (``c="$(curl ...)"; eval "$c"``)
                {
                    "type": "all",
                    "of": [
                        {
                            "type": "dynamic_shell",
                            "reason": [
                                "eval",
                                "pipe_to_shell",
                                "nested_dynamic",
                                "variable_command",
                            ],
                        },
                        {
                            "type": "text_regex",
                            "field": "command",
                            "pattern": _DOWNLOAD_ASSIGNED,
                        },
                    ],
                },
                # a downloaded variable run as code by an interpreter
                # (``c=$(curl ...); python3 -Ic "$c"``, ``bun -e "$c"``)
                {
                    "type": "all",
                    "of": [
                        {
                            "type": "text_regex",
                            "field": "command",
                            "pattern": _DOWNLOAD_ASSIGNED,
                        },
                        {
                            "type": "text_regex",
                            "field": "command",
                            "pattern": _VARIABLE_AS_CODE,
                        },
                    ],
                },
            ),
        ),
        _rule(
            "shell.unreadable",
            "ask",
            "Ask before running a shell command the gate could not read in "
            "full: the other rules could not be checked against it.",
            {"type": "dynamic_shell", "reason": ["parse_error", "encoded_command"]},
        ),
        _rule(
            "shell.unknown-directory",
            "ask",
            "Ask before running a command in a directory the gate could not "
            "work out from the command string: a rule scoped to a directory "
            "could apply there.",
            {"type": "unknown_directory"},
        ),
    ]


def builtin_document(disposable: Sequence[str] = ()) -> dict[str, Any]:
    """The built-in pack as a ledger document (``version`` and ``rules``).

    Parameters
    ----------
    disposable:
        Further directory patterns the user treats as disposable (the
        ``disposable`` list of ``config.json``), added to :data:`DISPOSABLE`.
    """
    return {"version": LEDGER_VERSION, "rules": _rules(disposable)}


@lru_cache(maxsize=8)
def builtin_rules(disposable: tuple[str, ...] = ()) -> tuple[Rule, ...]:
    """The validated built-in rules (see :func:`builtin_document`)."""
    document = builtin_document(disposable)
    return tuple(parse_ledger(document, origin="builtin", name="builtin"))
