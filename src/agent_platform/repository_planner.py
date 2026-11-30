"""RM-05: offline digest-bound plan records and deterministic template rendering.

SOURCE_ONLY. Pure data and validation: no file or network access, no process
spawning, no credentials, no clock, no entropy source, no environment access and no
persistence. A plan is *descriptive data*: it is not approval, authority, an
executable request, a release or evidence of live state, and a digest shows
integrity of the bytes only, not authenticity or freshness. See
docs/repository-manager-planning.md.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum

from agent_platform import repository_inspector as ri
from agent_platform import repository_manager as rm

PLAN = "AP-RM-PLAN/1"
CATALOG_VERSION = "AP-RM-TEMPLATES/1"
TEMPLATE_REVISION = "r1"
LINT_VERSION = "AP-RM-LINT/1"

MAX_PLAN_BYTES = 128 * 1024
MAX_DEPTH = 8
MAX_FILES = 8
MAX_FILE_BYTES = 16 * 1024
MAX_TREE_BYTES = 64 * 1024
MAX_LINT_BYTES = 64 * 1024
MAX_LINT_LINE = 2000
MAX_LINT_FINDINGS = 64
MAX_DENYLIST = 64

REASONS = frozenset(
    """not_bytes too_large bad_utf8 bad_json duplicate_key nonfinite_number too_deep
    too_many_items not_object unknown_field missing_field bad_type bad_value bad_range
    bad_identifier bad_digest unsupported_schema wrong_record not_sorted duplicate_item
    invalid_dependency unbound_value_forbidden state_mismatch coverage_mismatch
    scope_missing target_mismatch evidence_invalid evidence_mismatch plan_mismatch
    digest_mismatch authority_field render_mismatch path_invalid path_duplicate
    path_case_collision mode_unsupported file_too_large tree_too_large
    substitution_invalid lint_failed denylist_invalid label_invalid not_canonical
    audit_failure_context""".split()
)


class PlannerError(Exception):
    """Stable reason code plus a schema-defined location; never untrusted input."""

    def __init__(self, reason, where=""):
        self.reason = reason
        self.where = where
        super().__init__(f"{reason}:{where}" if where else reason)


def _fail(reason, where=""):
    if reason not in REASONS:  # pragma: no cover - programming error
        raise AssertionError(reason)
    raise PlannerError(reason, where)


_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_STEP_ID = re.compile(r"S[0-9]{2}")
_BP_ID = re.compile(r"B[0-9]{2}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_SECRET_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "akia")

_AUTHORITY_KEYS = frozenset(
    """admitted admission approved approval authorized authorization publish publication
    merge merged execute execution command commands url method headers body
    credential credentials token secret request requests hook hooks callback""".split()
)


def _text(value, pattern, where, reason="bad_identifier"):
    if type(value) is not str:
        _fail("bad_type", where)
    if pattern.fullmatch(value) is None or value.lower().startswith(_SECRET_PREFIXES):
        _fail(reason, where)
    return value


def _int(value, lo, hi, where):
    if type(value) is not int:
        _fail("bad_type", where)
    if not lo <= value <= hi:
        _fail("bad_range", where)
    return value


def _bool(value, where):
    if type(value) is not bool:
        _fail("bad_type", where)
    return value


def _choice(value, allowed, where):
    if type(value) is not str:
        _fail("bad_type", where)
    if value not in allowed:
        _fail("bad_value", where)
    return value


def _tuple(value, where, lo=0, hi=64):
    if type(value) is not tuple:
        _fail("bad_type", where)
    if len(value) > hi:
        _fail("too_many_items", where)
    if len(value) < lo:
        _fail("bad_range", where)
    return value


def _enum_member(value, enum, where):
    if type(value) is not enum:
        _fail("bad_type", where)


def _guard(fn, where):
    """Run an RM-02 check; map its stable reason without chaining the error."""
    reason = None
    try:
        fn()
    except rm.RepositoryManagerError as error:
        reason = error.reason
    if reason is not None:
        _fail("evidence_invalid", f"{where}.{reason}")


# --------------------------------------------------------------------------- lint


class LintRule(StrEnum):
    SECRET_PREFIX = "secret_prefix"
    AWS_KEY_ID = "aws_key_id"
    PRIVATE_KEY_BLOCK = "private_key_block"
    SLACK_TOKEN = "slack_token"
    BEARER_CREDENTIAL = "bearer_credential"
    CREDENTIAL_ASSIGNMENT = "credential_assignment"
    JWT_LIKE = "jwt_like"
    OPAQUE_RUN = "opaque_run"
    EMAIL_ADDRESS = "email_address"
    IPV4_ADDRESS = "ipv4_address"
    PRIVATE_PATH = "private_path"
    WORKFLOW_EXPRESSION = "workflow_expression"
    UNRESOLVED_PLACEHOLDER = "unresolved_placeholder"
    UNKNOWN_PLACEHOLDER = "unknown_placeholder"
    UNSAFE_CHARACTER = "unsafe_character"
    OVERSIZE_LINE = "oversize_line"
    PRIVATE_IDENTITY_TERM = "private_identity_term"
    PRIVATE_IDENTITY_ID = "private_identity_id"


class LintProfile(StrEnum):
    PUBLIC_SOURCE = "public_source"  # catalog, public source and fixture inputs
    RENDERED_ARTIFACT = "rendered_artifact"  # private rendered target files


_LINE_RULES = (
    (
        LintRule.SECRET_PREFIX,
        re.compile(r"gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}"),
    ),
    (LintRule.AWS_KEY_ID, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        LintRule.PRIVATE_KEY_BLOCK,
        re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----"),
    ),
    (LintRule.SLACK_TOKEN, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{8,}")),
    (LintRule.BEARER_CREDENTIAL, re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}")),
    (
        LintRule.CREDENTIAL_ASSIGNMENT,
        re.compile(
            r"\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\b"
            r"\s*[:=]\s*[^\s]{4,}",
            re.IGNORECASE,
        ),
    ),
    (
        LintRule.JWT_LIKE,
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    (LintRule.OPAQUE_RUN, re.compile(r"[A-Za-z0-9+/=_-]{48,}")),
    (
        LintRule.EMAIL_ADDRESS,
        re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}"),
    ),
    (
        LintRule.IPV4_ADDRESS,
        re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])"),
    ),
    (
        LintRule.PRIVATE_PATH,
        re.compile(r"/home/|/Users/|/root/|/srv/|[A-Za-z]:\\\\?Users\\\\?"),
    ),
    (LintRule.WORKFLOW_EXPRESSION, re.compile(r"\$\{\{")),
)
_PLACEHOLDER = re.compile(r"\{\{([^{}\n]{0,40})\}\}")
_ID_TOKEN = re.compile(r"(?<![0-9])[0-9]{3,17}(?![0-9])")
_UNSAFE_CHARS = frozenset(
    list(range(0, 9))
    + list(range(11, 32))
    + [127]
    + list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
    + [0xFEFF]
)


@dataclass(frozen=True, slots=True, repr=False)
class LintContext:
    """Explicit, caller-supplied private identity denylist (never stored in a plan)."""

    terms: tuple = ()
    ids: tuple = ()

    def __repr__(self):  # the denylist is private: counts only
        return f"LintContext(terms={len(self.terms)}, ids={len(self.ids)})"

    def __post_init__(self):
        _tuple(self.terms, "lint.terms", 0, MAX_DENYLIST)
        _tuple(self.ids, "lint.ids", 0, MAX_DENYLIST)
        for term in self.terms:
            if (
                type(term) is not str
                or not 3 <= len(term) <= 128
                or not term.isascii()
                or not term.isprintable()
            ):
                _fail("denylist_invalid", "lint.terms")
        for item in self.ids:
            if type(item) is not int or not 100 <= item <= rm.MAX_ID:
                _fail("denylist_invalid", "lint.ids")


@dataclass(frozen=True, slots=True)
class LintFinding:
    """A rule, a closed schema-defined location and a line number: nothing else."""

    rule: LintRule
    location: str
    line: int

    def __post_init__(self):
        _enum_member(self.rule, LintRule, "finding.rule")
        _location(self.location, "finding.location")
        _int(self.line, 0, 100000, "finding.line")


@dataclass(frozen=True, slots=True, repr=False)
class LintReport:
    """Findings carry a rule, a closed location and a line: never matched text."""

    profile: LintProfile
    scanned_bytes: int
    findings: tuple

    @property
    def ok(self):
        return not self.findings

    def __repr__(self):
        return f"LintReport({self.profile.value}, findings={len(self.findings)})"


def _location(value, where):
    """Locations are closed: a caller can never inject a path, name or token."""
    if type(value) is not str:
        _fail("bad_type", where)
    if value not in _locations():
        _fail("label_invalid", where)


def _locations():
    return (
        {"text"}
        | {f"template:{path}" for path in ALLOWED_PATHS}
        | {f"rendered:{path}" for path in ALLOWED_PATHS}
    )


def lint_text(text, location="text", profile=LintProfile.PUBLIC_SOURCE, context=None):
    """Bounded, deterministic lexical lint of one text. See the document for limits.

    `location` is one of the closed labels (`text`, `template:<catalog path>`,
    `rendered:<catalog path>`); arbitrary caller labels are refused rather than
    echoed. A clean report is not proof that no secret or private identity exists.
    """
    _location(location, "lint.location")
    _enum_member(profile, LintProfile, "lint.profile")
    if type(text) is not str:
        _fail("bad_type", "lint.text")
    context = LintContext() if context is None else context
    if type(context) is not LintContext:
        _fail("bad_type", "lint.context")
    encoded = None
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError:
        pass  # never chain: the error object would retain the offending text
    if encoded is None:
        _fail("bad_utf8", "lint.text")
    if len(encoded) > MAX_LINT_BYTES:  # the real byte length, before any scanning
        _fail("too_large", "lint.text")
    terms = tuple(t.lower() for t in context.terms)
    ids = frozenset(context.ids)
    found = set()
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw
        if len(line) > MAX_LINT_LINE:
            found.add((LintRule.OVERSIZE_LINE, number))
            line = line[:MAX_LINT_LINE]
        if any(ord(ch) in _UNSAFE_CHARS or ord(ch) > 127 for ch in line):
            found.add((LintRule.UNSAFE_CHARACTER, number))
        for rule, pattern in _LINE_RULES:
            if pattern.search(line):
                found.add((rule, number))
        if profile is LintProfile.RENDERED_ARTIFACT:
            if "{{" in line or "}}" in line:
                found.add((LintRule.UNRESOLVED_PLACEHOLDER, number))
        else:
            for match in _PLACEHOLDER.finditer(line):
                if match.group(1) not in _PLACEHOLDERS:
                    found.add((LintRule.UNKNOWN_PLACEHOLDER, number))
            stripped = _PLACEHOLDER.sub("", line)
            if "{{" in stripped or "}}" in stripped:
                found.add((LintRule.UNRESOLVED_PLACEHOLDER, number))
            lowered = line.lower()
            if any(term in lowered for term in terms):
                found.add((LintRule.PRIVATE_IDENTITY_TERM, number))
            if ids and any(int(t) in ids for t in _ID_TOKEN.findall(line)):
                found.add((LintRule.PRIVATE_IDENTITY_ID, number))
    if len(found) > MAX_LINT_FINDINGS:
        found = set(sorted(found, key=lambda f: (f[1], f[0].value))[:MAX_LINT_FINDINGS])
    ordered = sorted(found, key=lambda f: (f[1], f[0].value))
    return LintReport(
        profile,
        len(encoded),
        tuple(LintFinding(rule, location, number) for rule, number in ordered),
    )


def require_clean(report):
    """Raise a redacted error naming only the first rule, location and line."""
    if type(report) is not LintReport:
        _fail("bad_type", "lint.report")
    if report.findings:
        first = report.findings[0]
        _fail("lint_failed", f"{first.location}:{first.rule.value}:{first.line}")


# ----------------------------------------------------------------- template catalog

_PLACEHOLDERS = frozenset({"project_name", "description", "default_branch", "jobs"})

# The catalog: a small, fixed, generic public set. No includes, no commands, no
# expressions. The CI skeleton grants read-only contents, uses no actions, tools or
# secrets and substitutes only validated names into quoted or structural positions.
_TEMPLATES = (
    (
        ".github/workflows/ci.yml",
        "name: ci\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        '    branches: ["{{default_branch}}"]\n'
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "{{jobs}}",
    ),
    (
        ".gitignore",
        "# Generic ignore list\n__pycache__/\n*.py[cod]\n.venv/\nnode_modules/\n"
        "*.log\n.DS_Store\n",
    ),
    (
        "CONTRIBUTING.md",
        "# Contributing\n\n"
        "Describe how to propose changes, run the checks and request a review.\n"
        "Keep secrets, credentials and private identifiers out of the repository.\n",
    ),
    (
        "LICENSE-PLACEHOLDER.md",
        "# License placeholder\n\n"
        "No license has been selected for this repository.\n"
        "The repository owner must choose a license before publishing.\n",
    ),
    (
        "README.md",
        "# {{project_name}}\n\n{{description}}\n\n"
        "The default branch is `{{default_branch}}`.\n"
        "See CONTRIBUTING.md for how to propose changes.\n\n"
        "The generated CI workflow fails on purpose: each job is a placeholder that\n"
        "cannot report success until a separately reviewed check replaces it.\n",
    ),
)
_JOB_TEMPLATE = (
    "  {job_id}:\n"
    '    name: "{name}"\n'
    "    runs-on: ubuntu-24.04\n"
    "    timeout-minutes: 10\n"
    "    steps:\n"
    "      - name: fail closed until a reviewed check replaces this placeholder\n"
    "        run: |\n"
    '          echo "Placeholder check: not implemented, failing on purpose." >&2\n'
    "          exit 1\n"
)
ALLOWED_PATHS = tuple(path for path, _body in _TEMPLATES)
ALLOWED_MODE = "100644"

_PROJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .-]{0,62}")
_DESCRIPTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,;:'()/-]{0,199}")


def _no_ctrl(value):
    return all(ord(c) < 127 and ord(c) >= 32 for c in value)


@dataclass(frozen=True, slots=True, repr=False)
class RenderInputs:
    """Explicit bounded data substitutions; nothing is read from any target."""

    project_name: str
    description: str
    default_branch: str
    check_names: tuple = ()

    def __repr__(self):  # target data stays out of logs
        return f"RenderInputs(checks={len(self.check_names)})"

    def __post_init__(self):
        for value, pattern, where in (
            (self.project_name, _PROJECT_NAME, "render.project_name"),
            (self.description, _DESCRIPTION, "render.description"),
        ):
            if type(value) is not str:
                _fail("bad_type", where)
            if pattern.fullmatch(value) is None or not _no_ctrl(value):
                _fail("substitution_invalid", where)
        _guard(
            lambda: rm.Repository(_PROBE_REF, "private", self.default_branch),
            "render.branch",
        )
        _tuple(self.check_names, "render.check_names", 0, rm.MAX_CHECKS)
        for name in self.check_names:
            _guard(lambda n=name: rm.CheckPin(n, 1), "render.check_name")
        if list(self.check_names) != sorted(set(self.check_names)):
            _fail("not_sorted", "render.check_names")


_PROBE_REF = rm.RepositoryRef(rm.Owner(1, "probe", "User"), 1, "probe", "probe/probe")


def _render_files(inputs):
    jobs = "".join(
        _JOB_TEMPLATE.format(job_id=f"job_{i}", name=name)
        for i, name in enumerate(inputs.check_names or ("ci",), 1)
    )
    values = {
        "project_name": inputs.project_name,
        "description": inputs.description,
        "default_branch": inputs.default_branch,
        "jobs": jobs,
    }
    files = []
    for path, body in _TEMPLATES:
        report = lint_text(body, f"template:{path}", LintProfile.PUBLIC_SOURCE)
        require_clean(report)
        text = body
        for key, value in values.items():
            text = text.replace("{{" + key + "}}", value)
        require_clean(
            lint_text(text, f"rendered:{path}", LintProfile.RENDERED_ARTIFACT)
        )
        files.append(RenderedFile(path, ALLOWED_MODE, text.encode("ascii")))
    return tuple(files)


def _valid_path(path):
    if type(path) is not str:
        _fail("bad_type", "file.path")
    if (
        path not in ALLOWED_PATHS
        or path.startswith("/")
        or "\\" in path
        or ".." in path.split("/")
        or "//" in path
    ):
        _fail("path_invalid", "file.path")


@dataclass(frozen=True, slots=True, repr=False)
class RenderedFile:
    """One immutable in-memory file: an allowlisted path, a fixed mode and bytes."""

    path: str
    mode: str
    content: bytes

    def __post_init__(self):
        _valid_path(self.path)
        if type(self.mode) is not str:
            _fail("bad_type", "file.mode")
        if self.mode != ALLOWED_MODE:
            _fail("mode_unsupported", "file.mode")
        if type(self.content) is not bytes:
            _fail("bad_type", "file.content")
        if len(self.content) > MAX_FILE_BYTES:
            _fail("file_too_large", "file.content")

    @property
    def sha256(self):
        return hashlib.sha256(self.content).hexdigest()

    def __repr__(self):  # never the bytes
        return f"RenderedFile({self.path}, {self.mode}, {len(self.content)}B)"

    def binding(self):
        return FileBinding(self.path, self.mode, len(self.content), self.sha256)


@dataclass(frozen=True, slots=True, repr=False)
class FileBinding:
    path: str
    mode: str
    size: int
    sha256: str

    def __post_init__(self):
        _valid_path(self.path)
        if self.mode != ALLOWED_MODE or type(self.mode) is not str:
            _fail("mode_unsupported", "binding.mode")
        _int(self.size, 0, MAX_FILE_BYTES, "binding.size")
        _text(self.sha256, _SHA256, "binding.sha256", "bad_digest")

    def __repr__(self):  # a catalog path only, never the digest
        return f"FileBinding({self.path})"

    def wire(self):
        return {
            "path": self.path,
            "mode": self.mode,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True, repr=False)
class RenderBinding:
    """The digests a plan binds: exact paths, modes, sizes, hashes and the revision."""

    catalog_version: str
    template_revision: str
    lint_version: str
    files: tuple
    manifest_sha256: str

    def __post_init__(self):
        if (self.catalog_version, self.template_revision, self.lint_version) != (
            CATALOG_VERSION,
            TEMPLATE_REVISION,
            LINT_VERSION,
        ):
            _fail("render_mismatch", "render.version")
        _tuple(self.files, "render.files", 1, MAX_FILES)
        for item in self.files:
            if type(item) is not FileBinding:
                _fail("bad_type", "render.files")
        paths = [f.path for f in self.files]
        if paths != sorted(paths):
            _fail("not_sorted", "render.files")
        if len(set(paths)) != len(paths):
            _fail("path_duplicate", "render.files")
        if len({p.lower() for p in paths}) != len(paths):
            _fail("path_case_collision", "render.files")
        if sum(f.size for f in self.files) > MAX_TREE_BYTES:
            _fail("tree_too_large", "render.files")
        if paths != list(ALLOWED_PATHS) or any(
            f.mode != ALLOWED_MODE for f in self.files
        ):
            _fail("render_mismatch", "render.files")  # exactly the catalog, no more
        _text(self.manifest_sha256, _SHA256, "render.manifest_sha256", "bad_digest")
        if self.manifest_sha256 != _files_manifest(self.files):
            _fail("render_mismatch", "render.manifest_sha256")

    def __repr__(self):  # no path list, digest or version
        return f"RenderBinding(files={len(self.files)})"

    def wire(self):
        return {
            "catalog_version": self.catalog_version,
            "template_revision": self.template_revision,
            "lint_version": self.lint_version,
            "files": [f.wire() for f in self.files],
            "manifest_sha256": self.manifest_sha256,
        }


def _files_manifest(files):
    """Digest over exact paths, modes, sizes and hashes: not a commit or tree id."""
    body = {
        "catalog_version": CATALOG_VERSION,
        "template_revision": TEMPLATE_REVISION,
        "files": [f.wire() for f in files],
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class RenderedTree:
    """The rendered bytes for operator review, bound to the inputs that produced them.

    It cannot be built with arbitrary content: the files must equal the catalog
    rendered with exactly these inputs. It is not a commit or a Git tree.
    """

    inputs: RenderInputs
    files: tuple

    def __post_init__(self):
        if type(self.inputs) is not RenderInputs:
            _fail("bad_type", "tree.inputs")
        _tuple(self.files, "tree.files", 1, MAX_FILES)
        for item in self.files:
            if type(item) is not RenderedFile:
                _fail("bad_type", "tree.files")
        if sum(len(f.content) for f in self.files) > MAX_TREE_BYTES:
            _fail("tree_too_large", "tree.files")
        if self.files != _render_files(self.inputs):
            _fail("render_mismatch", "tree.files")

    def binding(self):
        bound = tuple(f.binding() for f in self.files)
        return RenderBinding(
            CATALOG_VERSION,
            TEMPLATE_REVISION,
            LINT_VERSION,
            bound,
            _files_manifest(bound),
        )

    def __repr__(self):
        return f"RenderedTree(files={len(self.files)})"


def render_tree(inputs):
    """Deterministic rendering of the fixed catalog; lint-clean or a redacted error."""
    if type(inputs) is not RenderInputs:
        _fail("bad_type", "render.inputs")
    return RenderedTree(inputs, _render_files(inputs))


def lint_catalog():
    """Lint every public catalog template; used by tests and by every render."""
    reports = [
        lint_text(body, f"template:{path}", LintProfile.PUBLIC_SOURCE)
        for path, body in _TEMPLATES
    ]
    for report in reports:
        require_clean(report)
    return tuple(reports)


# ------------------------------------------------------------------ control tables

C = rm.Control
SCOPE_OF = {
    C.REPO_ALLOW_MERGE_COMMIT: "baseline_settings",
    C.REPO_ALLOW_SQUASH_MERGE: "baseline_settings",
    C.REPO_ALLOW_REBASE_MERGE: "baseline_settings",
    C.REPO_ALLOW_AUTO_MERGE: "baseline_settings",
    C.REPO_DELETE_BRANCH_ON_MERGE: "baseline_settings",
    C.ACTIONS_ALLOWED_ACTIONS: "actions_permissions",
    C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS: "actions_permissions",
    C.ACTIONS_CAN_APPROVE_PULL_REQUESTS: "actions_permissions",
    C.BRANCH_REQUIRE_PULL_REQUEST: "branch_protection",
    C.BRANCH_REQUIRED_APPROVALS: "branch_protection",
    C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: "branch_protection",
    C.BRANCH_REQUIRE_UP_TO_DATE: "branch_protection",
    C.BRANCH_REQUIRE_LINEAR_HISTORY: "branch_protection",
    C.BRANCH_ALLOW_FORCE_PUSHES: "branch_protection",
    C.BRANCH_ALLOW_DELETIONS: "branch_protection",
    C.BRANCH_REQUIRED_CHECKS: "required_checks",
    C.OBSERVE_COLLABORATOR_COUNT: "audit_read",
    C.OBSERVE_INSTALLED_APP_COUNT: "audit_read",
    C.OBSERVE_DEPLOY_KEY_COUNT: "audit_read",
}
# ADR 012 section 10 stage in which a control is configured or observed
STAGE_OF = {
    **{c: 5 for c in C if SCOPE_OF[c] in ("baseline_settings", "actions_permissions")},
    **{c: 7 for c in C if SCOPE_OF[c] == "branch_protection"},
    C.BRANCH_REQUIRED_CHECKS: 9,
    **{c: 5 for c in C if SCOPE_OF[c] == "audit_read"},
}
assert set(SCOPE_OF) == set(C) == set(STAGE_OF)
assert set(SCOPE_OF.values()) <= rm.ADMIN_SCOPES


class PlanKind(StrEnum):
    EXISTING = "existing"
    CREATION = "creation"


class PlanState(StrEnum):
    NO_CHANGE = "NO_CHANGE"
    CANDIDATES = "CANDIDATES"
    MANUAL_OR_UNRESOLVED = "MANUAL_OR_UNRESOLVED"
    BLOCKED = "BLOCKED"


class Disposition(StrEnum):
    NO_CHANGE = "NO_CHANGE"
    CANDIDATE_CHANGE = "CANDIDATE_CHANGE"
    MANUAL = "MANUAL"
    BLOCKED_SCOPE = "BLOCKED_SCOPE"
    BLOCKED_PLAN = "BLOCKED_PLAN"
    OBSERVATION_ONLY = "OBSERVATION_ONLY"
    PENDING_CREATION = "PENDING_CREATION"


class StepKind(StrEnum):
    SET_CONTROL = "SET_CONTROL"
    OBSERVE_CHECK_IDENTITY = "OBSERVE_CHECK_IDENTITY"
    RENDER_LOCAL = "RENDER_LOCAL"
    OPERATOR_APPROVAL = "OPERATOR_APPROVAL"
    CREATE_REPOSITORY = "CREATE_REPOSITORY"
    VERIFY_BIND_REPOSITORY = "VERIFY_BIND_REPOSITORY"
    BASELINE_CONFIGURATION = "BASELINE_CONFIGURATION"
    INITIAL_COMMIT = "INITIAL_COMMIT"
    INITIAL_PROTECTION = "INITIAL_PROTECTION"
    CONFIGURE_REQUIRED_CHECKS = "CONFIGURE_REQUIRED_CHECKS"
    FINAL_VERIFICATION = "FINAL_VERIFICATION"


class StepStatus(StrEnum):
    CANDIDATE = "CANDIDATE"
    SYMBOLIC = "SYMBOLIC"
    OFFLINE_DONE = "OFFLINE_DONE"
    EXTERNAL = "EXTERNAL"
    BLOCKED = "BLOCKED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class BindingKind(StrEnum):
    REPOSITORY_IDENTITY = "repository_identity"
    INITIAL_COMMIT = "initial_commit"
    CHECK_IDENTITY = "check_identity"


# closed, stable reason codes for dispositions, steps and plan states
CODES = frozenset(
    """compliant evaluated observation_only observed_difference_hardening
    widens_permission weakens_protection enables_auto_merge branch_deletion_behavior
    selected_actions_policy check_pin_replacement merge_method_ordering
    dependency_unresolved approvals_decrease scope_missing audit_failure
    stop_observed identity_incomplete contradictory_evidence incomplete_evidence
    creation_pending rendered_locally approval_out_of_scope
    creation_blocked_name_absence_unestablished blocked_by_dependency
    binding_point_unbound no_required_checks""".split()
)

HARDEN_REASON = "observed_difference_hardening"
GATE_REASONS = frozenset(
    {
        "audit_failure",
        "stop_observed",
        "identity_incomplete",
        "contradictory_evidence",
        "incomplete_evidence",
    }
)
_MANUAL_REASONS = frozenset(
    {
        "enables_auto_merge",
        "widens_permission",
        "merge_method_ordering",
        "branch_deletion_behavior",
        "selected_actions_policy",
        "weakens_protection",
        "approvals_decrease",
        "check_pin_replacement",
        "dependency_unresolved",
    }
)
_ALL_RESULTS = frozenset(r.value for r in rm.Result) | {"NOT_OBSERVED"}
# disposition -> (allowed result labels, allowed reason codes)
_DISPOSITION_RULES = {
    Disposition.NO_CHANGE: (frozenset({"COMPLIANT"}), frozenset({"compliant"})),
    Disposition.OBSERVATION_ONLY: (
        frozenset({"COMPLIANT", "NONCOMPLIANT"}),
        frozenset({"observation_only"}),
    ),
    Disposition.CANDIDATE_CHANGE: (
        frozenset({"NONCOMPLIANT"}),
        frozenset({HARDEN_REASON}),
    ),
    Disposition.MANUAL: (frozenset({"NONCOMPLIANT"}), _MANUAL_REASONS),
    Disposition.BLOCKED_SCOPE: (
        frozenset({"NONCOMPLIANT"}),
        frozenset({"scope_missing"}),
    ),
    Disposition.BLOCKED_PLAN: (_ALL_RESULTS, GATE_REASONS),
    Disposition.PENDING_CREATION: (
        frozenset({"NOT_OBSERVED"}),
        frozenset({"creation_pending"}),
    ),
}
_SCOPED_DISPOSITIONS = (
    Disposition.NO_CHANGE,
    Disposition.OBSERVATION_ONLY,
    Disposition.CANDIDATE_CHANGE,
    Disposition.MANUAL,
    Disposition.BLOCKED_SCOPE,
)

# per-binding-point acceptance predicates (closed vocabulary; nothing is bound here)
ACCEPTANCE = {
    BindingKind.REPOSITORY_IDENTITY: (
        "binding_provenance_is_independent_of_the_creation_effect",
        "owner_id_login_type_equal_precreation",
        "repository_id_positive_integer_from_independent_read",
        "repository_name_equals_precreation",
        "visibility_and_default_branch_equal_precreation",
    ),
    BindingKind.INITIAL_COMMIT: (
        "commit_observed_by_independent_read_not_echoed",
        "single_initial_commit_on_the_default_branch",
        "tree_files_equal_the_bound_render_manifest",
    ),
    BindingKind.CHECK_IDENTITY: (
        "app_id_positive_integer_equals_manifest_pin",
        "check_name_exact_equals_manifest_pin",
        "match_is_identity_only_not_ci_success_or_requiredness",
        "observation_status_matched_at_an_exact_commit",
    ),
}


def _wire_value(control, value):
    if control is C.BRANCH_REQUIRED_CHECKS:
        return [{"name": p.name, "app_id": p.app_id} for p in value]
    return value


def _value_from_wire(control, value, where):
    if control is not C.BRANCH_REQUIRED_CHECKS:
        return value
    if type(value) is not list:
        _fail("bad_type", where)
    if len(value) > rm.MAX_CHECKS:
        _fail("too_many_items", where)
    pins = []
    for item in value:
        item = _obj(item, where, ("name", "app_id"))
        pins.append(_pin(item))
    return tuple(pins)


def _pin(item):
    reason = None
    try:
        return rm.CheckPin(item["name"], item["app_id"])
    except rm.RepositoryManagerError as error:
        reason = error.reason
    _fail("evidence_invalid", f"check.{reason}")


# ------------------------------------------------------------------------ records


def _optional(value, check, where):
    if value is None:
        return None
    return check(value, where)


@dataclass(frozen=True, slots=True, repr=False)
class ControlDisposition:
    """One control: its result label, closed disposition and reason, never a request."""

    control: rm.Control
    blocking: bool
    scope: str
    result: str  # an rm.Result value, or NOT_OBSERVED for a creation plan
    result_sha256: object
    disposition: Disposition
    reason: str
    stage: object  # creation lifecycle stage; None for an existing repository
    before: object  # affirmatively observed value of a NONCOMPLIANT control, else None
    after: object  # the desired value of the control

    def __post_init__(self):
        _enum_member(self.control, rm.Control, "disposition.control")
        _bool(self.blocking, "disposition.blocking")
        if self.scope != SCOPE_OF[self.control]:
            _fail("coverage_mismatch", "disposition.scope")
        _choice(
            self.result,
            {r.value for r in rm.Result} | {"NOT_OBSERVED"},
            "disposition.result",
        )
        _optional(
            self.result_sha256,
            lambda v, w: _text(v, _SHA256, w, "bad_digest"),
            "disposition.result_sha256",
        )
        _enum_member(self.disposition, Disposition, "disposition.disposition")
        _choice(self.reason, CODES, "disposition.reason")
        if self.stage is not None:
            _int(self.stage, 1, 10, "disposition.stage")
        _guard(
            lambda: rm.ControlSetting(self.control, True, self.after),
            "disposition.after",
        )
        if self.before is not None:
            _guard(
                lambda: rm.Observation(self.control, True, self.before),
                "disposition.before",
            )
        pending = self.disposition is Disposition.PENDING_CREATION
        unobserved = self.result == "NOT_OBSERVED"
        if pending and not unobserved:
            _fail("state_mismatch", "disposition.result")
        if unobserved and self.disposition not in (
            Disposition.PENDING_CREATION,
            Disposition.BLOCKED_PLAN,
        ):
            _fail("state_mismatch", "disposition.result")
        if pending != (self.stage is not None):
            _fail("state_mismatch", "disposition.stage")
        if (self.result_sha256 is None) != unobserved:
            _fail("state_mismatch", "disposition.result_sha256")
        results, reasons = _DISPOSITION_RULES[self.disposition]
        if self.result not in results or self.reason not in reasons:
            _fail("state_mismatch", "disposition.reason")
        audit = self.scope == "audit_read"
        if self.disposition in _SCOPED_DISPOSITIONS and audit != (
            self.disposition is Disposition.OBSERVATION_ONLY
        ):
            _fail("state_mismatch", "disposition.scope")
        gated = self.disposition is Disposition.BLOCKED_PLAN
        if gated and unobserved != (self.reason == "audit_failure"):
            _fail("state_mismatch", "disposition.result")
        if (self.before is not None) != (self.result == "NONCOMPLIANT" and not gated):
            _fail("state_mismatch", "disposition.before")
        if self.before is not None and self.before == self.after:
            _fail("state_mismatch", "disposition.before")  # no affirmative difference
        if self.disposition in (Disposition.CANDIDATE_CHANGE, Disposition.MANUAL):
            _check_direction(self)

    def __repr__(self):  # a schema label and a closed disposition only
        return f"ControlDisposition({self.control.value}, {self.disposition.value})"

    def wire(self):
        return {
            "control": self.control.value,
            "blocking": self.blocking,
            "scope": self.scope,
            "result": self.result,
            "result_sha256": self.result_sha256,
            "disposition": self.disposition.value,
            "reason": self.reason,
            "stage": self.stage,
            "before": None
            if self.before is None
            else _wire_value(self.control, self.before),
            "after": _wire_value(self.control, self.after),
        }


@dataclass(frozen=True, slots=True, repr=False)
class BindingPoint:
    """A future value that is deliberately unknown here: no value, only a predicate."""

    bp_id: str
    kind: BindingKind
    established_by: str
    acceptance: tuple
    expected_check: object = None

    def __post_init__(self):
        _text(self.bp_id, _BP_ID, "binding_point.bp_id")
        _enum_member(self.kind, BindingKind, "binding_point.kind")
        _text(self.established_by, _STEP_ID, "binding_point.established_by")
        if self.acceptance != ACCEPTANCE[self.kind]:
            _fail("bad_value", "binding_point.acceptance")
        if (self.kind is BindingKind.CHECK_IDENTITY) != (
            self.expected_check is not None
        ):
            _fail("state_mismatch", "binding_point.expected_check")
        if (
            self.expected_check is not None
            and type(self.expected_check) is not rm.CheckPin
        ):
            _fail("bad_type", "binding_point.expected_check")

    def __repr__(self):  # never the expected check name or App ID
        return f"BindingPoint({self.bp_id}, {self.kind.value})"

    def wire(self):
        return {
            "bp_id": self.bp_id,
            "kind": self.kind.value,
            "established_by": self.established_by,
            "state": "unbound",
            "acceptance": list(self.acceptance),
            "expected_check": None
            if self.expected_check is None
            else {
                "name": self.expected_check.name,
                "app_id": self.expected_check.app_id,
            },
        }


@dataclass(frozen=True, slots=True, repr=False)
class Step:
    """A symbolic step: closed kind, status and reason, never a command or request."""

    step_id: str
    kind: StepKind
    stage: object
    control: object
    scope: object
    status: StepStatus
    reason: str
    depends_on: tuple
    binding_points: tuple

    def __post_init__(self):
        _text(self.step_id, _STEP_ID, "step.step_id")
        _enum_member(self.kind, StepKind, "step.kind")
        if self.stage is not None:
            _int(self.stage, 1, 10, "step.stage")
        if self.control is not None:
            _enum_member(self.control, rm.Control, "step.control")
        if self.scope is not None:
            _choice(self.scope, rm.ADMIN_SCOPES, "step.scope")
        _enum_member(self.status, StepStatus, "step.status")
        _choice(self.reason, CODES, "step.reason")
        _tuple(self.depends_on, "step.depends_on", 0, 8)
        for dep in self.depends_on:
            _text(dep, _STEP_ID, "step.depends_on")
        if list(self.depends_on) != sorted(set(self.depends_on)) or any(
            d >= self.step_id for d in self.depends_on
        ):
            _fail("invalid_dependency", "step.depends_on")
        _tuple(self.binding_points, "step.binding_points", 0, rm.MAX_CHECKS)
        for bp in self.binding_points:
            _text(bp, _BP_ID, "step.binding_points")
        if list(self.binding_points) != sorted(set(self.binding_points)):
            _fail("invalid_dependency", "step.binding_points")
        if (self.kind is StepKind.SET_CONTROL) != (self.control is not None):
            _fail("state_mismatch", "step.control")
        if self.control is not None and self.scope != SCOPE_OF[self.control]:
            _fail("coverage_mismatch", "step.scope")
        if (
            self.kind is StepKind.SET_CONTROL
            and self.status is not StepStatus.CANDIDATE
        ):
            _fail("state_mismatch", "step.status")
        if (
            self.status is StepStatus.CANDIDATE
            and self.kind is not StepKind.SET_CONTROL
        ):
            _fail("state_mismatch", "step.status")

    def __repr__(self):
        return f"Step({self.step_id}, {self.kind.value}, {self.status.value})"

    def wire(self):
        return {
            "step_id": self.step_id,
            "kind": self.kind.value,
            "stage": self.stage,
            "control": None if self.control is None else self.control.value,
            "scope": self.scope,
            "status": self.status.value,
            "reason": self.reason,
            "depends_on": list(self.depends_on),
            "binding_points": list(self.binding_points),
        }


@dataclass(frozen=True, slots=True, repr=False)
class SnapshotBinding:
    """The exact snapshot an existing-repository plan was derived from (digests)."""

    actual_sha256: str
    provenance: str
    source_ref: str
    observed_at: str
    identity_complete: bool
    complete: bool
    overall: str
    report_sha256: object

    def __repr__(self):  # no digest, reference or time
        return f"SnapshotBinding(complete={self.complete})"

    def __post_init__(self):
        _text(self.actual_sha256, _SHA256, "snapshot.actual_sha256", "bad_digest")
        _choice(self.provenance, rm.PROVENANCES, "snapshot.provenance")
        _text(self.source_ref, _REF, "snapshot.source_ref")
        _text(self.observed_at, _STAMP, "snapshot.observed_at", "bad_value")
        _bool(self.identity_complete, "snapshot.identity_complete")
        _bool(self.complete, "snapshot.complete")
        if self.complete and not self.identity_complete:
            _fail("state_mismatch", "snapshot.complete")
        _choice(self.overall, {r.value for r in rm.Result}, "snapshot.overall")
        _optional(
            self.report_sha256,
            lambda v, w: _text(v, _SHA256, w, "bad_digest"),
            "snapshot.report_sha256",
        )

    def wire(self):
        return {
            "actual_sha256": self.actual_sha256,
            "provenance": self.provenance,
            "source_ref": self.source_ref,
            "observed_at": self.observed_at,
            "identity_complete": self.identity_complete,
            "complete": self.complete,
            "overall": self.overall,
            "report_sha256": self.report_sha256,
        }


_INSPECTION_OUTCOMES = frozenset({"none", "inspection", "audit_failure"})
_NOTE_CODES = frozenset(n.value for n in ri.NoteCode)
_FAILURE_KINDS = frozenset(k.value for k in ri.FailureKind)


@dataclass(frozen=True, slots=True, repr=False)
class InspectionBinding:
    """Descriptive metadata of the RM-04 outcome. Input data, not authentication."""

    outcome: str
    calls: int
    note_codes: tuple
    credential_class: object
    stop_present: bool
    failure_kind: object
    failure_stage: object
    failure_reason: object

    def __post_init__(self):
        _choice(self.outcome, _INSPECTION_OUTCOMES, "inspection.outcome")
        _int(self.calls, 0, 1000, "inspection.calls")
        _tuple(self.note_codes, "inspection.note_codes", 0, len(_NOTE_CODES))
        for code in self.note_codes:
            _choice(code, _NOTE_CODES, "inspection.note_codes")
        if list(self.note_codes) != sorted(set(self.note_codes)):
            _fail("not_sorted", "inspection.note_codes")
        _optional(
            self.credential_class,
            lambda v, w: _text(v, _CODE_LABEL, w),
            "inspection.credential_class",
        )
        _bool(self.stop_present, "inspection.stop_present")
        _optional(
            self.failure_kind,
            lambda v, w: _choice(v, _FAILURE_KINDS, w),
            "inspection.failure_kind",
        )
        _optional(
            self.failure_stage,
            lambda v, w: _choice(v, {"initial", "final", "build"}, w),
            "inspection.failure_stage",
        )
        _optional(
            self.failure_reason,
            lambda v, w: _choice(v, rm.UNAVAILABLE_REASONS, w),
            "inspection.failure_reason",
        )
        failed = self.outcome == "audit_failure"
        if failed != (self.failure_kind is not None) or failed != (
            self.failure_stage is not None
        ):
            _fail("state_mismatch", "inspection.failure_kind")
        if not failed and self.failure_reason is not None:
            _fail("state_mismatch", "inspection.failure_reason")
        if self.outcome == "none" and (
            self.calls or self.note_codes or self.credential_class or self.stop_present
        ):
            _fail("state_mismatch", "inspection.outcome")
        if failed and (self.note_codes or self.credential_class is not None):
            _fail("state_mismatch", "inspection.outcome")

    def __repr__(self):  # the outcome label only
        return f"InspectionBinding({self.outcome})"

    def wire(self):
        return {
            "outcome": self.outcome,
            "calls": self.calls,
            "note_codes": list(self.note_codes),
            "credential_class": self.credential_class,
            "stop_present": self.stop_present,
            "failure_kind": self.failure_kind,
            "failure_stage": self.failure_stage,
            "failure_reason": self.failure_reason,
        }


_CODE_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_NAME_OUTCOMES = frozenset({"not_inspected"} | {o.value for o in ri.NameOutcome})


@dataclass(frozen=True, slots=True, repr=False)
class NameGate:
    """The authoritative-absence gate. It can never be opened by a caller.

    The recorded outcome is descriptive: whatever it is, including no inspection at
    all, automated creation stays blocked.
    """

    outcome: str
    reason: object
    stop_present: bool

    def __post_init__(self):
        _choice(self.outcome, _NAME_OUTCOMES, "name_gate.outcome")
        _optional(
            self.reason,
            lambda v, w: _choice(v, rm.UNAVAILABLE_REASONS, w),
            "name_gate.reason",
        )
        _bool(self.stop_present, "name_gate.stop_present")

    def __repr__(self):
        return f"NameGate({self.outcome})"

    def wire(self):
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "stop_present": self.stop_present,
            "absence_established": False,
            "creation_permitted": False,
        }


def derive_state(dispositions):
    """The single source of truth for the plan state; the validator re-derives it."""
    if any(d.disposition is Disposition.BLOCKED_PLAN for d in dispositions):
        return PlanState.BLOCKED
    if any(d.disposition is Disposition.PENDING_CREATION for d in dispositions):
        return PlanState.BLOCKED
    if any(d.disposition is Disposition.CANDIDATE_CHANGE for d in dispositions):
        return PlanState.CANDIDATES
    clean = (Disposition.NO_CHANGE, Disposition.OBSERVATION_ONLY)
    if all(d.disposition in clean and d.result == "COMPLIANT" for d in dispositions):
        return PlanState.NO_CHANGE
    return PlanState.MANUAL_OR_UNRESOLVED


_CREATION_KINDS = (
    StepKind.RENDER_LOCAL,
    StepKind.OPERATOR_APPROVAL,
    StepKind.CREATE_REPOSITORY,
    StepKind.VERIFY_BIND_REPOSITORY,
    StepKind.BASELINE_CONFIGURATION,
    StepKind.INITIAL_COMMIT,
    StepKind.INITIAL_PROTECTION,
    StepKind.OBSERVE_CHECK_IDENTITY,
    StepKind.CONFIGURE_REQUIRED_CHECKS,
    StepKind.FINAL_VERIFICATION,
)
_STEP_KIND_OF_BINDING = {
    BindingKind.REPOSITORY_IDENTITY: StepKind.VERIFY_BIND_REPOSITORY,
    BindingKind.INITIAL_COMMIT: StepKind.INITIAL_COMMIT,
    BindingKind.CHECK_IDENTITY: StepKind.OBSERVE_CHECK_IDENTITY,
}


@dataclass(frozen=True, slots=True, repr=False)
class Plan:
    """A closed, immutable, digest-bound description. Not approval or authority."""

    plan_id: str
    kind: PlanKind
    state: PlanState
    state_reason: str
    target: object
    profile_sha256: str
    manifest_sha256: str
    pins_sha256: str
    desired_sha256: str
    snapshot: object
    inspection: object
    name_gate: object
    render: object
    pins_scope: tuple
    required_scopes: tuple
    dispositions: tuple
    steps: tuple
    binding_points: tuple

    def __post_init__(self):
        _text(self.plan_id, _REF, "plan.plan_id")
        _enum_member(self.kind, PlanKind, "plan.kind")
        _enum_member(self.state, PlanState, "plan.state")
        _choice(self.state_reason, CODES, "plan.state_reason")
        existing = self.kind is PlanKind.EXISTING
        if type(self.target) is not (
            rm.ExistingTarget if existing else rm.CreationTarget
        ):
            _fail("target_mismatch", "plan.target")
        for name in (
            "profile_sha256",
            "manifest_sha256",
            "pins_sha256",
            "desired_sha256",
        ):
            _text(getattr(self, name), _SHA256, f"plan.{name}", "bad_digest")
        if existing and self.pins_sha256 != self.target.pins_sha256:
            _fail("target_mismatch", "plan.pins_sha256")
        if not existing and self.pins_sha256 != self.target.precreation_sha256:
            _fail("target_mismatch", "plan.pins_sha256")
        for name, expected in (
            ("snapshot", SnapshotBinding),
            ("inspection", InspectionBinding),
            ("name_gate", NameGate),
            ("render", RenderBinding),
        ):
            value = getattr(self, name)
            if value is not None and type(value) is not expected:
                _fail("bad_type", f"plan.{name}")
        if existing != (self.inspection is not None) or existing == (
            self.name_gate is not None
        ):
            _fail("state_mismatch", "plan.shape")
        if existing == (self.render is not None):
            _fail("state_mismatch", "plan.render")
        if (self.snapshot is not None) != (
            existing and self.inspection.outcome != "audit_failure"
        ):
            _fail("state_mismatch", "plan.snapshot")
        _scope_tuple(self.pins_scope, "plan.pins_scope")
        _scope_tuple(self.required_scopes, "plan.required_scopes")
        self._check_collections()
        self._check_desired()
        if self.state is not derive_state(self.dispositions):
            _fail("state_mismatch", "plan.state")
        if (self.state is PlanState.BLOCKED) != (self.state_reason != "evaluated"):
            _fail("state_mismatch", "plan.state_reason")
        if existing:
            self._check_existing()
        else:
            self._check_creation()
        if not set(self.required_scopes) <= set(self.pins_scope):
            _fail("scope_missing", "plan.required_scopes")

    def _check_desired(self):
        """The desired state the dispositions imply must itself be a valid RM-02 one.

        Reuses the RM-02 model (at least one blocking control, merge methods not all
        disabled, approvals only with a pull-request requirement); nothing stronger.
        """
        settings = tuple(
            rm.ControlSetting(d.control, d.blocking, d.after) for d in self.dispositions
        )
        _guard(
            lambda: rm.DesiredState("plan-check", "plan-check", self.target, settings),
            "desired",
        )

    def _gate_reason(self):
        """The plan-wide gate that the recorded evidence implies."""
        if self.inspection.outcome == "audit_failure":
            return "audit_failure"
        if self.inspection.stop_present:
            return "stop_observed"
        if not self.snapshot.identity_complete:
            return "identity_incomplete"
        if any(d.result == "CONTRADICTORY" for d in self.dispositions):
            return "contradictory_evidence"
        if not self.snapshot.complete:
            return "incomplete_evidence"
        return "evaluated"

    def _check_existing(self):
        if self.snapshot is not None:
            # exact completeness semantics, independent of gate precedence: STOP,
            # contradiction or an incomplete identity can never mask a false claim
            observed = all(
                d.result in ("COMPLIANT", "NONCOMPLIANT") for d in self.dispositions
            )
            if self.snapshot.complete != (self.snapshot.identity_complete and observed):
                _fail("state_mismatch", "plan.snapshot")
        _check_prerequisites(self.dispositions)
        reason = self._gate_reason()
        if self.state_reason != reason:
            _fail("state_mismatch", "plan.state_reason")
        results = {d.result for d in self.dispositions}
        if reason == "evaluated":
            if not results <= {"COMPLIANT", "NONCOMPLIANT"}:
                _fail("state_mismatch", "plan.dispositions")
        else:
            if any(
                d.disposition is not Disposition.BLOCKED_PLAN or d.reason != reason
                for d in self.dispositions
            ):
                _fail("state_mismatch", "plan.dispositions")
            if reason == "incomplete_evidence" and not results & {
                "UNVERIFIED",
                "UNSUPPORTED",
            }:
                _fail("state_mismatch", "plan.snapshot")
        if self.snapshot is not None and self.snapshot.overall != _overall(
            self.dispositions, self.snapshot.complete
        ):
            _fail("state_mismatch", "plan.snapshot")
        scopes = set(self.pins_scope)
        for item in self.dispositions:
            has = item.scope in scopes
            if item.disposition is Disposition.CANDIDATE_CHANGE and not has:
                _fail("scope_missing", "plan.dispositions")
            if item.disposition is Disposition.BLOCKED_SCOPE and has:
                _fail("state_mismatch", "plan.dispositions")
        candidates = {
            d.control
            for d in self.dispositions
            if d.disposition is Disposition.CANDIDATE_CHANGE
        }
        if set(self.required_scopes) != {"audit_read"} | {
            SCOPE_OF[c] for c in candidates
        }:
            _fail("scope_missing", "plan.required_scopes")
        steps, points = (
            ((), ()) if reason != "evaluated" else _existing_steps(self.dispositions)
        )
        if self.steps != steps or self.binding_points != points:
            _fail("state_mismatch", "plan.steps")

    def _check_creation(self):
        if self.state_reason != "creation_blocked_name_absence_unestablished":
            _fail("state_mismatch", "plan.state_reason")
        for item in self.dispositions:
            if item.stage != STAGE_OF[item.control]:
                _fail("state_mismatch", "plan.dispositions")
        checks = next(
            (
                d.after
                for d in self.dispositions
                if d.control is C.BRANCH_REQUIRED_CHECKS
            ),
            (),
        )
        steps, points = _creation_steps(checks)
        if self.steps != steps or self.binding_points != points:
            _fail("state_mismatch", "plan.steps")
        needed = {"create_repository", "audit_read"} | {
            d.scope for d in self.dispositions
        }
        if set(self.required_scopes) != needed:
            _fail("scope_missing", "plan.required_scopes")

    def _check_collections(self):
        _tuple(self.dispositions, "plan.dispositions", 1, len(rm.Control))
        for item in self.dispositions:
            if type(item) is not ControlDisposition:
                _fail("bad_type", "plan.dispositions")
        keys = [d.control.value for d in self.dispositions]
        if keys != sorted(keys):
            _fail("not_sorted", "plan.dispositions")
        if len(set(keys)) != len(keys):
            _fail("duplicate_item", "plan.dispositions")
        _tuple(self.steps, "plan.steps", 0, 40)
        for index, step in enumerate(self.steps, 1):
            if type(step) is not Step:
                _fail("bad_type", "plan.steps")
            if step.step_id != f"S{index:02d}":
                _fail("not_sorted", "plan.steps")
        ids = {s.step_id for s in self.steps}
        _tuple(self.binding_points, "plan.binding_points", 0, 20)
        for index, bp in enumerate(self.binding_points, 1):
            if type(bp) is not BindingPoint:
                _fail("bad_type", "plan.binding_points")
            if bp.bp_id != f"B{index:02d}":
                _fail("not_sorted", "plan.binding_points")
            owner = next(
                (s for s in self.steps if s.step_id == bp.established_by), None
            )
            if owner is None or owner.kind is not _STEP_KIND_OF_BINDING[bp.kind]:
                _fail("invalid_dependency", "plan.binding_points")
        bp_ids = {b.bp_id for b in self.binding_points}
        for step in self.steps:
            if (
                not set(step.depends_on) <= ids
                or not set(step.binding_points) <= bp_ids
            ):
                _fail("invalid_dependency", "plan.steps")
            for bp_id in step.binding_points:
                bp = next(b for b in self.binding_points if b.bp_id == bp_id)
                if (
                    bp.established_by >= step.step_id
                    and bp.established_by != step.step_id
                ):
                    _fail("invalid_dependency", "plan.steps")

    def __repr__(self):  # never the identity, the digests or any value
        return f"Plan({self.kind.value}, {self.state.value}, steps={len(self.steps)})"

    def wire(self):
        return {
            "schema": PLAN,
            "plan_id": self.plan_id,
            "kind": self.kind.value,
            "state": self.state.value,
            "state_reason": self.state_reason,
            "target": self.target.wire(),
            "profile_sha256": self.profile_sha256,
            "manifest_sha256": self.manifest_sha256,
            "pins_sha256": self.pins_sha256,
            "desired_sha256": self.desired_sha256,
            "snapshot": None if self.snapshot is None else self.snapshot.wire(),
            "inspection": None if self.inspection is None else self.inspection.wire(),
            "name_gate": None if self.name_gate is None else self.name_gate.wire(),
            "render": None if self.render is None else self.render.wire(),
            "pins_scope": list(self.pins_scope),
            "required_scopes": list(self.required_scopes),
            "dispositions": [d.wire() for d in self.dispositions],
            "steps": [s.wire() for s in self.steps],
            "binding_points": [b.wire() for b in self.binding_points],
        }


def _scope_tuple(value, where):
    _tuple(value, where, 1, len(rm.ADMIN_SCOPES))
    for item in value:
        _choice(item, rm.ADMIN_SCOPES, where)
    if list(value) != sorted(set(value)):
        _fail("not_sorted", where)


def dumps(plan):
    """Deterministic canonical bytes (same rules as the RM-02 records)."""
    if type(plan) is not Plan:
        _fail("bad_type", "plan")
    return rm.dumps(plan)


def digest(plan):
    if type(plan) is not Plan:
        _fail("bad_type", "plan")
    return rm.digest(plan)


# --------------------------------------------------------------- disposition matrix

_MERGE_METHODS = (
    C.REPO_ALLOW_MERGE_COMMIT,
    C.REPO_ALLOW_SQUASH_MERGE,
    C.REPO_ALLOW_REBASE_MERGE,
)
_RESTRICTIVE = frozenset(
    {
        C.BRANCH_REQUIRE_PULL_REQUEST,
        C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
        C.BRANCH_REQUIRE_UP_TO_DATE,
        C.BRANCH_REQUIRE_LINEAR_HISTORY,
    }
)
_PERMISSIVE = frozenset({C.BRANCH_ALLOW_FORCE_PUSHES, C.BRANCH_ALLOW_DELETIONS})
_HARDEN = "observed_difference_hardening"


def _method_stays(control, desired, actual):
    """Another merge method observed on and desired on: it stays available."""
    for other in _MERGE_METHODS:
        if other is control:
            continue
        seen = actual.observation_of(other)
        if seen is not None and seen.observed and seen.value is True:
            if desired.value_of(other) is True:
                return True
    return False


def _mutation(control, wanted, seen, desired, actual):
    """(is_hardening_candidate, reason) for an affirmative observed difference.

    Only narrowing changes with single, unambiguous mutation semantics are candidate
    changes. Everything that widens a permission, weakens or removes a protection,
    changes branch deletion behavior, depends on an unresolved ordering or replaces
    a set is MANUAL. The matrix is fixed here and documented.
    """
    if control is C.REPO_ALLOW_AUTO_MERGE:
        return (True, _HARDEN) if wanted is False else (False, "enables_auto_merge")
    if control in _MERGE_METHODS:
        if wanted is True:
            return False, "widens_permission"
        if _method_stays(control, desired, actual):
            return True, _HARDEN
        return False, "merge_method_ordering"
    if control is C.REPO_DELETE_BRANCH_ON_MERGE:
        return (
            (True, _HARDEN) if wanted is False else (False, "branch_deletion_behavior")
        )
    if control is C.ACTIONS_ALLOWED_ACTIONS:
        if "selected" in (wanted, seen):
            return False, "selected_actions_policy"
        if (seen, wanted) == ("all", "local_only"):
            return True, _HARDEN
        return False, "widens_permission"
    if control is C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS:
        return (True, _HARDEN) if wanted == "read" else (False, "widens_permission")
    if control is C.ACTIONS_CAN_APPROVE_PULL_REQUESTS:
        return (True, _HARDEN) if wanted is False else (False, "widens_permission")
    if control in _RESTRICTIVE:
        return (True, _HARDEN) if wanted is True else (False, "weakens_protection")
    if control in _PERMISSIVE:
        return (True, _HARDEN) if wanted is False else (False, "weakens_protection")
    if control is C.BRANCH_REQUIRED_APPROVALS:
        return (True, _HARDEN) if wanted > seen else (False, "approvals_decrease")
    if control is C.BRANCH_REQUIRED_CHECKS:
        if set(seen) <= set(wanted) and tuple(seen) != tuple(wanted):
            return True, _HARDEN  # additions only
        return False, "check_pin_replacement"
    return False, "dependency_unresolved"  # observe.*: never an effect


# ------------------------------------------------------------------- plan builders


_SEVERITY = (
    "CONTRADICTORY",
    "UNVERIFIED",
    "UNSUPPORTED",
    "NONCOMPLIANT",
    "COMPLIANT",
)


def _overall(dispositions, complete):
    """The RM-02 aggregate, recomputed from the recorded blocking result labels."""
    blocking = {d.result for d in dispositions if d.blocking}
    worst = next(lvl for lvl in _SEVERITY if lvl in blocking or lvl == "COMPLIANT")
    return "UNVERIFIED" if worst == "COMPLIANT" and not complete else worst


def _check_direction(item):
    """A candidate must narrow; a manual item must carry the reason that fits it."""
    control, after, before = item.control, item.after, item.before
    if control in _MERGE_METHODS:
        hardening = after is False and before is True
        reason = "widens_permission"
        ordering = "merge_method_ordering"
    else:
        hardening, reason = _mutation(control, after, before, None, None)
        ordering = (
            "dependency_unresolved" if control is C.BRANCH_REQUIRED_APPROVALS else None
        )
    if item.disposition is Disposition.CANDIDATE_CHANGE:
        valid = hardening
    elif hardening:
        valid = item.reason == ordering  # narrowing that waits on something else
    else:
        valid = item.reason == reason
    if not valid:
        _fail("state_mismatch", "disposition.reason")


def _check_prerequisites(dispositions):
    """Cross-control prerequisites that the recorded dispositions must satisfy.

    A required-approvals candidate needs the pull-request requirement: desired true
    and either already compliant or itself a candidate (the exact dependency is
    derived with the steps). Disabling a merge method needs another method that is
    desired on and already observed on (a compliant NO_CHANGE item). Conversely a
    manual item that records the unmet prerequisite may not hide a met one.
    """
    by = {d.control: d for d in dispositions}
    pr = by.get(C.BRANCH_REQUIRE_PULL_REQUEST)
    pull_request_ready = (
        pr is not None
        and pr.after is True
        and pr.disposition in (Disposition.NO_CHANGE, Disposition.CANDIDATE_CHANGE)
    )
    for item in dispositions:
        if item.control is C.BRANCH_REQUIRED_APPROVALS:
            if (
                item.disposition is Disposition.CANDIDATE_CHANGE
                and not pull_request_ready
            ):
                _fail("invalid_dependency", "plan.dispositions")
            if (
                item.disposition is Disposition.MANUAL
                and item.reason == "dependency_unresolved"
                and pull_request_ready
            ):
                _fail("invalid_dependency", "plan.dispositions")
        if (
            item.control in _MERGE_METHODS
            and item.before is True
            and item.after is False
        ):
            stays = any(
                other.control in _MERGE_METHODS
                and other.control is not item.control
                and other.disposition is Disposition.NO_CHANGE
                and other.after is True
                for other in dispositions
            )
            if item.disposition is Disposition.CANDIDATE_CHANGE and not stays:
                _fail("invalid_dependency", "plan.dispositions")
            if (
                item.disposition is Disposition.MANUAL
                and item.reason == "merge_method_ordering"
                and stays
            ):
                _fail("invalid_dependency", "plan.dispositions")


def _ref_check(value, where):
    return _text(value, _REF, where)


def _wrap_inputs(fn, where):
    _guard(fn, where)


def _validated_desired(profile, manifest, pins, desired, mode):
    if (
        type(profile) is not rm.Profile
        or type(manifest) is not rm.Manifest
        or type(desired) is not rm.DesiredState
    ):
        _fail("bad_type", "plan.inputs")
    expected_pins = rm.ExistingPins if mode is PlanKind.EXISTING else rm.PreCreation
    if type(pins) is not expected_pins:
        _fail("target_mismatch", "plan.pins")
    _guard(lambda: rm.verify_desired(desired, profile, manifest, pins), "desired")
    expected = rm.ExistingTarget if mode is PlanKind.EXISTING else rm.CreationTarget
    if type(desired.target) is not expected:
        _fail("target_mismatch", "plan.target")


def _typed_stop(value):
    if value is not None and type(value) is not ri.StopMetadata:
        _fail("bad_type", "plan.inspection.stop")


def _check_inspection_shape(inspection):
    """RM-04 records are plain dataclasses: check every field read from them."""
    if type(inspection.calls) is not tuple:
        _fail("bad_type", "plan.inspection.calls")
    _typed_stop(inspection.stop)
    if type(inspection) is ri.AuditFailure:
        if type(inspection.kind) is not ri.FailureKind:
            _fail("bad_type", "plan.inspection.kind")
        return
    if type(inspection.notes) is not tuple:
        _fail("bad_type", "plan.inspection.notes")
    for note in inspection.notes:
        if type(note) is not ri.Note or type(note.code) is not ri.NoteCode:
            _fail("bad_type", "plan.inspection.notes")
    if type(inspection.results) is not tuple:
        _fail("bad_type", "plan.inspection.results")


def _inspection_binding(inspection):
    if inspection is None:
        return InspectionBinding("none", 0, (), None, False, None, None, None)
    if type(inspection) is ri.Inspection:
        codes = tuple(sorted({n.code.value for n in inspection.notes}))
        return InspectionBinding(
            "inspection",
            min(len(inspection.calls), 1000),
            codes,
            inspection.credential_class,
            inspection.stop is not None,
            None,
            None,
            None,
        )
    return InspectionBinding(
        "audit_failure",
        min(len(inspection.calls), 1000),
        (),
        None,
        inspection.stop is not None,
        inspection.kind.value,
        inspection.stage,
        inspection.reason,
    )


def _existing_evidence(desired, actual, results, inspection, report):
    """Recompute every claim; nothing caller-supplied is trusted by itself."""
    if inspection is not None and type(inspection) not in (
        ri.Inspection,
        ri.AuditFailure,
    ):
        _fail("bad_type", "plan.inspection")
    if inspection is not None:
        _check_inspection_shape(inspection)
    if type(inspection) is ri.AuditFailure:
        if actual is not None or results not in (None, ()) or report is not None:
            _fail("audit_failure_context", "plan.evidence")
        return None, (), None, None
    if type(actual) is not rm.ActualState:
        _fail("bad_type", "plan.actual")
    if type(results) is not tuple:
        _fail("bad_type", "plan.results")
    _guard(lambda: rm.verify_actual(actual, desired), "actual")
    for item in results:
        if type(item) is not rm.ControlResult:
            _fail("bad_type", "plan.results")
    ordered = tuple(sorted(results, key=lambda r: r.control.value))
    if tuple(r.control for r in ordered) != tuple(c.control for c in desired.controls):
        _fail("coverage_mismatch", "plan.results")  # every control, blocking or not
    box = []
    _guard(lambda: box.append(rm.summarize(desired, actual, ordered)), "results")
    overall = box[0]
    effective = report
    if inspection is not None:
        if (
            inspection.actual != actual
            or tuple(sorted(inspection.results, key=lambda r: r.control.value))
            != ordered
            or inspection.overall != overall
            or (report is not None and report != inspection.report)
        ):
            _fail("evidence_mismatch", "plan.inspection")
        effective = inspection.report
    if effective is not None:
        _guard(
            lambda: rm.verify_compliance(effective, desired, actual, ordered), "report"
        )
    return actual, ordered, overall, effective


def _gate(actual, results, inspection):
    if type(inspection) is ri.AuditFailure:
        return "audit_failure"
    if inspection is not None and inspection.stop is not None:
        return "stop_observed"
    if not actual.repository.complete:
        return "identity_incomplete"
    if any(r.result is rm.Result.CONTRADICTORY for r in results):
        return "contradictory_evidence"
    if not actual.complete:  # any unobserved control, blocking or not
        return "incomplete_evidence"
    return None


def _existing_dispositions(pins, desired, actual, results, gate):
    by_control = {r.control: r for r in results}
    out = {}
    pending_approvals = None
    for setting in desired.controls:
        control = setting.control
        after = setting.value
        if gate is not None:
            result = by_control.get(control)
            out[control] = ControlDisposition(
                control,
                setting.blocking,
                SCOPE_OF[control],
                "NOT_OBSERVED" if result is None else result.result.value,
                None if result is None else rm.digest(result),
                Disposition.BLOCKED_PLAN,
                gate,
                None,
                None,
                after,
            )
            continue
        result = by_control[control]
        before = (
            result.evidence.observed
            if result.result is rm.Result.NONCOMPLIANT
            else None
        )
        disposition, reason = _control_disposition(
            control, result, after, before, pins, desired, actual
        )
        if (
            control is C.BRANCH_REQUIRED_APPROVALS
            and disposition is Disposition.CANDIDATE_CHANGE
        ):
            pending_approvals = (setting, result, before)
            continue
        out[control] = _disposition(setting, result, before, disposition, reason)
    if pending_approvals is not None:
        setting, result, before = pending_approvals
        dep = out.get(C.BRANCH_REQUIRE_PULL_REQUEST)
        ok = dep is not None and dep.disposition in (
            Disposition.NO_CHANGE,
            Disposition.CANDIDATE_CHANGE,
        )
        disposition = Disposition.CANDIDATE_CHANGE if ok else Disposition.MANUAL
        reason = _HARDEN if ok else "dependency_unresolved"
        out[C.BRANCH_REQUIRED_APPROVALS] = _disposition(
            setting, result, before, disposition, reason
        )
    return tuple(out[s.control] for s in desired.controls)


def _disposition(setting, result, before, disposition, reason):
    return ControlDisposition(
        setting.control,
        setting.blocking,
        SCOPE_OF[setting.control],
        result.result.value,
        rm.digest(result),
        disposition,
        reason,
        None,
        before,
        setting.value,
    )


def _control_disposition(control, result, after, before, pins, desired, actual):
    if SCOPE_OF[control] == "audit_read":
        return Disposition.OBSERVATION_ONLY, "observation_only"
    if result.result is rm.Result.COMPLIANT:
        return Disposition.NO_CHANGE, "compliant"
    if result.result is not rm.Result.NONCOMPLIANT:
        # unreachable once the snapshot is complete: only observed controls can be
        # compliant or noncompliant, and any other result is a plan-wide gate
        _fail("evidence_mismatch", "plan.results")
    hardening, reason = _mutation(control, after, before, desired, actual)
    if not hardening:
        return Disposition.MANUAL, reason
    if SCOPE_OF[control] not in pins.admin_scope:
        return Disposition.BLOCKED_SCOPE, "scope_missing"
    return Disposition.CANDIDATE_CHANGE, reason


def _existing_steps(dispositions):
    """Candidate steps in the fixed control order; dependencies are explicit."""
    wanted = {
        d.control: d
        for d in dispositions
        if d.disposition is Disposition.CANDIDATE_CHANGE
    }
    steps, points = [], []
    step_of = {}
    for control in C:
        item = wanted.get(control)
        if item is None:
            continue
        depends, bps = [], []
        if (
            control is C.BRANCH_REQUIRED_APPROVALS
            and C.BRANCH_REQUIRE_PULL_REQUEST in step_of
        ):
            depends.append(step_of[C.BRANCH_REQUIRE_PULL_REQUEST])
        if control is C.BRANCH_REQUIRED_CHECKS:
            observed = {p.name: p.app_id for p in item.before}
            added = [p for p in item.after if observed.get(p.name) != p.app_id]
            sid = f"S{len(steps) + 1:02d}"
            steps.append(
                Step(
                    sid,
                    StepKind.OBSERVE_CHECK_IDENTITY,
                    None,
                    None,
                    "audit_read",
                    StepStatus.SYMBOLIC,
                    "binding_point_unbound",
                    (),
                    (),
                )
            )
            for pin in added:
                bp = f"B{len(points) + 1:02d}"
                points.append(
                    BindingPoint(
                        bp,
                        BindingKind.CHECK_IDENTITY,
                        sid,
                        ACCEPTANCE[BindingKind.CHECK_IDENTITY],
                        pin,
                    )
                )
                bps.append(bp)
            depends.append(sid)
        sid = f"S{len(steps) + 1:02d}"
        steps.append(
            Step(
                sid,
                StepKind.SET_CONTROL,
                None,
                control,
                SCOPE_OF[control],
                StepStatus.CANDIDATE,
                item.reason,
                tuple(sorted(depends)),
                tuple(bps),
            )
        )
        step_of[control] = sid
    return tuple(steps), tuple(points)


def build_existing_plan(
    plan_id,
    profile,
    manifest,
    pins,
    desired,
    actual,
    results,
    *,
    inspection=None,
    report=None,
):
    """Plan an existing repository from fully recomputed, bound evidence.

    Offline and pure: it never calls the inspector or any transport. The result is a
    description, not approval or authority.
    """
    _text(plan_id, _REF, "plan.plan_id")
    _validated_desired(profile, manifest, pins, desired, PlanKind.EXISTING)
    if "audit_read" not in pins.admin_scope:
        _fail("scope_missing", "plan.pins_scope")
    actual, ordered, overall, effective = _existing_evidence(
        desired, actual, results, inspection, report
    )
    gate = "audit_failure" if actual is None else _gate(actual, ordered, inspection)
    dispositions = _existing_dispositions(pins, desired, actual, ordered, gate)
    steps, points = ((), ()) if gate else _existing_steps(dispositions)
    candidates = {
        d.control for d in dispositions if d.disposition is Disposition.CANDIDATE_CHANGE
    }
    snapshot = None
    if actual is not None:
        snapshot = SnapshotBinding(
            rm.digest(actual),
            actual.provenance,
            actual.source_ref,
            actual.observed_at,
            actual.repository.complete,
            actual.complete,
            overall.value,
            None if effective is None else rm.digest(effective),
        )
    plan = Plan(
        plan_id,
        PlanKind.EXISTING,
        derive_state(dispositions),
        gate or "evaluated",
        desired.target,
        rm.digest(profile),
        rm.digest(manifest),
        rm.digest(pins),
        rm.digest(desired),
        snapshot,
        _inspection_binding(inspection),
        None,
        None,
        pins.admin_scope,
        tuple(sorted({"audit_read"} | {SCOPE_OF[c] for c in candidates})),
        dispositions,
        steps,
        points,
    )
    return plan


def verify_existing_plan(
    plan,
    profile,
    manifest,
    pins,
    desired,
    actual,
    results,
    *,
    inspection=None,
    report=None,
):
    """Rebuild the plan from authoritative inputs; any difference is a mismatch."""
    if type(plan) is not Plan or plan.kind is not PlanKind.EXISTING:
        _fail("plan_mismatch", "plan")
    expected = build_existing_plan(
        plan.plan_id,
        profile,
        manifest,
        pins,
        desired,
        actual,
        results,
        inspection=inspection,
        report=report,
    )
    if expected != plan:
        _fail("plan_mismatch", "plan")


def _creation_steps(checks):
    """ADR 012 section 10 stages 1 to 10 as symbolic steps; creation is BLOCKED."""
    block = "blocked_by_dependency"
    have = bool(checks)
    na = (StepStatus.NOT_APPLICABLE, "no_required_checks")
    pending = (StepStatus.BLOCKED, block)
    check_bps = tuple(f"B{i:02d}" for i in range(3, 3 + len(checks)))
    rows = (
        (
            StepKind.RENDER_LOCAL,
            1,
            None,
            StepStatus.OFFLINE_DONE,
            "rendered_locally",
            (),
        ),
        (
            StepKind.OPERATOR_APPROVAL,
            2,
            None,
            StepStatus.EXTERNAL,
            "approval_out_of_scope",
            (),
        ),
        (
            StepKind.CREATE_REPOSITORY,
            3,
            "create_repository",
            StepStatus.BLOCKED,
            "creation_blocked_name_absence_unestablished",
            (),
        ),
        (StepKind.VERIFY_BIND_REPOSITORY, 4, "audit_read", *pending, ("B01",)),
        (StepKind.BASELINE_CONFIGURATION, 5, None, *pending, ()),
        (StepKind.INITIAL_COMMIT, 6, None, *pending, ("B02",)),
        (StepKind.INITIAL_PROTECTION, 7, None, *pending, ()),
        (
            StepKind.OBSERVE_CHECK_IDENTITY,
            8,
            "audit_read",
            *(pending if have else na),
            check_bps,
        ),
        (
            StepKind.CONFIGURE_REQUIRED_CHECKS,
            9,
            "required_checks",
            *(pending if have else na),
            check_bps,
        ),
        (StepKind.FINAL_VERIFICATION, 10, "audit_read", *pending, ()),
    )
    steps = []
    for index, (kind, stage, scope, status, reason, bps) in enumerate(rows, 1):
        steps.append(
            Step(
                f"S{index:02d}",
                kind,
                stage,
                None,
                scope,
                status,
                reason,
                (f"S{index - 1:02d}",) if index > 1 else (),
                bps,
            )
        )
    points = [
        BindingPoint(
            "B01",
            BindingKind.REPOSITORY_IDENTITY,
            "S04",
            ACCEPTANCE[BindingKind.REPOSITORY_IDENTITY],
        ),
        BindingPoint(
            "B02",
            BindingKind.INITIAL_COMMIT,
            "S06",
            ACCEPTANCE[BindingKind.INITIAL_COMMIT],
        ),
    ]
    for index, pin in enumerate(checks, 3):
        points.append(
            BindingPoint(
                f"B{index:02d}",
                BindingKind.CHECK_IDENTITY,
                "S08",
                ACCEPTANCE[BindingKind.CHECK_IDENTITY],
                pin,
            )
        )
    return tuple(steps), tuple(points)


def _name_gate(name_inspection):
    if name_inspection is None:
        return NameGate("not_inspected", None, False)
    if type(name_inspection) is not ri.NameInspection:
        _fail("bad_type", "plan.name_inspection")
    if type(name_inspection.outcome) is not ri.NameOutcome:
        _fail("bad_type", "plan.name_inspection.outcome")
    _typed_stop(name_inspection.stop)
    return NameGate(
        name_inspection.outcome.value,
        name_inspection.reason,
        name_inspection.stop is not None,
    )


def build_creation_plan(
    plan_id, profile, manifest, pre, desired, rendered, *, name_inspection=None
):
    """Plan a creation as symbolic stages 1 to 10; creation itself is always BLOCKED.

    There is no parameter that can establish authoritative name absence: whatever
    NameInspection is supplied, or none, the creation step and everything depending
    on it stay blocked. No repository ID or other future value is ever invented.
    """
    _text(plan_id, _REF, "plan.plan_id")
    _validated_desired(profile, manifest, pre, desired, PlanKind.CREATION)
    if type(rendered) is not RenderedTree:
        _fail("bad_type", "plan.rendered")
    gate = _name_gate(name_inspection)
    checks = desired.value_of(C.BRANCH_REQUIRED_CHECKS) or ()
    if (
        rendered.inputs.default_branch != pre.default_branch
        or rendered.inputs.check_names != tuple(p.name for p in checks)
    ):
        _fail("render_mismatch", "plan.rendered")
    needed = {"create_repository", "audit_read"} | {
        SCOPE_OF[s.control] for s in desired.controls
    }
    if not needed <= set(pre.admin_scope):
        _fail("scope_missing", "plan.pins_scope")
    dispositions = tuple(
        ControlDisposition(
            s.control,
            s.blocking,
            SCOPE_OF[s.control],
            "NOT_OBSERVED",
            None,
            Disposition.PENDING_CREATION,
            "creation_pending",
            STAGE_OF[s.control],
            None,
            s.value,
        )
        for s in desired.controls
    )
    steps, points = _creation_steps(tuple(checks))
    return Plan(
        plan_id,
        PlanKind.CREATION,
        PlanState.BLOCKED,
        "creation_blocked_name_absence_unestablished",
        desired.target,
        rm.digest(profile),
        rm.digest(manifest),
        rm.digest(pre),
        rm.digest(desired),
        None,
        None,
        gate,
        rendered.binding(),
        pre.admin_scope,
        tuple(sorted(needed)),
        dispositions,
        steps,
        points,
    )


def verify_creation_plan(
    plan, profile, manifest, pre, desired, rendered, *, name_inspection=None
):
    if type(plan) is not Plan or plan.kind is not PlanKind.CREATION:
        _fail("plan_mismatch", "plan")
    expected = build_creation_plan(
        plan.plan_id,
        profile,
        manifest,
        pre,
        desired,
        rendered,
        name_inspection=name_inspection,
    )
    if expected != plan:
        _fail("plan_mismatch", "plan")


def verify_digest(plan, expected_sha256):
    """Integrity of the exact bytes only: not authenticity, authority or freshness."""
    _text(expected_sha256, _SHA256, "plan.digest", "bad_digest")
    if digest(plan) != expected_sha256:
        _fail("digest_mismatch", "plan")


# ------------------------------------------------------------------------- parsing


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("duplicate_key")
        result[key] = value
    return result


def _constant(_name):
    _fail("nonfinite_number")


def _float(_text_value):
    _fail("bad_type")


def _integer(text):
    if len(text) > 17:
        _fail("bad_range")
    return int(text)


def _depth_ok(node):
    stack = [(node, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            return False
        if type(item) is dict:
            stack.extend((v, depth + 1) for v in item.values())
        elif type(item) is list:
            stack.extend((v, depth + 1) for v in item)
    return True


def _load(raw):
    if type(raw) is not bytes:
        _fail("not_bytes")
    if len(raw) > MAX_PLAN_BYTES:
        _fail("too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None  # the error object would retain the raw input
    if text is None:
        _fail("bad_utf8")
    failure = None
    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_constant,
            parse_float=_float,
            parse_int=_integer,
        )
    except RecursionError:
        failure = "too_deep"
    except ValueError:  # JSONDecodeError retains the document
        failure = "bad_json"
    if failure:
        _fail(failure)
    if not _depth_ok(data):
        _fail("too_deep")
    if type(data) is not dict:
        _fail("not_object")
    if "schema" not in data:
        _fail("missing_field", "schema")
    if type(data["schema"]) is not str:
        _fail("bad_type", "schema")
    if data["schema"] != PLAN:
        _fail(
            "wrong_record" if data["schema"] in rm.SCHEMAS else "unsupported_schema",
            "schema",
        )
    return data


def _obj(value, where, required):
    if type(value) is not dict:
        _fail("not_object", where)
    for key in value:
        if key in _AUTHORITY_KEYS:
            _fail("authority_field", where)
    if set(value) - set(required):
        _fail("unknown_field", where)
    if set(required) - set(value):
        _fail("missing_field", where)
    return value


def _arr(value, where, hi=64):
    if type(value) is not list:
        _fail("bad_type", where)
    if len(value) > hi:
        _fail("too_many_items", where)
    return value


def _member(enum, value, where):
    if type(value) is not str:
        _fail("bad_type", where)
    found = None
    try:
        found = enum(value)
    except ValueError:
        pass
    if found is None:
        _fail("bad_value", where)
    return found


def _owner_from(d, where):
    o = _obj(d, where, ("id", "login", "type"))
    box = []
    _guard(lambda: box.append(rm.Owner(o["id"], o["login"], o["type"])), where)
    return box[0]


def _target_from_wire(d):
    if type(d) is not dict or "mode" not in d:
        _fail("missing_field", "plan.target")
    mode = _choice(d["mode"], {"existing", "creation"}, "plan.target.mode")
    box = []
    if mode == "existing":
        t = _obj(d, "plan.target", ("mode", "repository", "pins_sha256"))
        r = _obj(
            t["repository"],
            "plan.target.repository",
            ("owner", "id", "name", "full_name", "visibility", "default_branch"),
        )
        owner = _owner_from(r["owner"], "plan.target.owner")
        _guard(
            lambda: box.append(
                rm.ExistingTarget(
                    rm.Repository(
                        rm.RepositoryRef(owner, r["id"], r["name"], r["full_name"]),
                        r["visibility"],
                        r["default_branch"],
                    ),
                    t["pins_sha256"],
                )
            ),
            "plan.target",
        )
        return box[0]
    t = _obj(
        d,
        "plan.target",
        ("mode", "owner", "repository", "intent_id", "precreation_sha256"),
    )
    r = _obj(
        t["repository"],
        "plan.target.repository",
        ("name", "visibility", "default_branch"),
    )
    owner = _owner_from(t["owner"], "plan.target.owner")
    _guard(
        lambda: box.append(
            rm.CreationTarget(
                owner,
                r["name"],
                r["visibility"],
                r["default_branch"],
                t["intent_id"],
                t["precreation_sha256"],
            )
        ),
        "plan.target",
    )
    return box[0]


def _disposition_from(d):
    d = _obj(
        d,
        "plan.disposition",
        (
            "control",
            "blocking",
            "scope",
            "result",
            "result_sha256",
            "disposition",
            "reason",
            "stage",
            "before",
            "after",
        ),
    )
    control = _member(rm.Control, d["control"], "disposition.control")
    before = d["before"]
    return ControlDisposition(
        control,
        d["blocking"],
        d["scope"],
        d["result"],
        d["result_sha256"],
        _member(Disposition, d["disposition"], "disposition.disposition"),
        d["reason"],
        d["stage"],
        None
        if before is None
        else _value_from_wire(control, before, "disposition.before"),
        _value_from_wire(control, d["after"], "disposition.after"),
    )


def _step_from(d):
    d = _obj(
        d,
        "plan.step",
        (
            "step_id",
            "kind",
            "stage",
            "control",
            "scope",
            "status",
            "reason",
            "depends_on",
            "binding_points",
        ),
    )
    control = d["control"]
    return Step(
        d["step_id"],
        _member(StepKind, d["kind"], "step.kind"),
        d["stage"],
        None if control is None else _member(rm.Control, control, "step.control"),
        d["scope"],
        _member(StepStatus, d["status"], "step.status"),
        d["reason"],
        tuple(_arr(d["depends_on"], "step.depends_on", 8)),
        tuple(_arr(d["binding_points"], "step.binding_points", rm.MAX_CHECKS)),
    )


def _point_from(d):
    d = _obj(
        d,
        "plan.binding_point",
        ("bp_id", "kind", "established_by", "state", "acceptance", "expected_check"),
    )
    if d["state"] != "unbound" or type(d["state"]) is not str:
        _fail("unbound_value_forbidden", "binding_point.state")
    pin = d["expected_check"]
    return BindingPoint(
        d["bp_id"],
        _member(BindingKind, d["kind"], "binding_point.kind"),
        d["established_by"],
        tuple(_arr(d["acceptance"], "binding_point.acceptance", 8)),
        None
        if pin is None
        else _pin(_obj(pin, "binding_point.expected_check", ("name", "app_id"))),
    )


def _render_from(d):
    d = _obj(
        d,
        "plan.render",
        (
            "catalog_version",
            "template_revision",
            "lint_version",
            "files",
            "manifest_sha256",
        ),
    )
    files = tuple(
        FileBinding(**_obj(f, "render.file", ("path", "mode", "size", "sha256")))
        for f in _arr(d["files"], "render.files", MAX_FILES)
    )
    return RenderBinding(
        d["catalog_version"],
        d["template_revision"],
        d["lint_version"],
        files,
        d["manifest_sha256"],
    )


def parse_plan(raw):
    """Parse canonical plan bytes; direct construction validates identically."""
    d = _obj(
        _load(raw),
        "plan",
        (
            "schema",
            "plan_id",
            "kind",
            "state",
            "state_reason",
            "target",
            "profile_sha256",
            "manifest_sha256",
            "pins_sha256",
            "desired_sha256",
            "snapshot",
            "inspection",
            "name_gate",
            "render",
            "pins_scope",
            "required_scopes",
            "dispositions",
            "steps",
            "binding_points",
        ),
    )
    snap = d["snapshot"]
    insp = d["inspection"]
    gate = d["name_gate"]
    render = d["render"]
    if gate is not None:
        gate = _obj(
            gate,
            "plan.name_gate",
            (
                "outcome",
                "reason",
                "stop_present",
                "absence_established",
                "creation_permitted",
            ),
        )
        if (
            gate["absence_established"] is not False
            or gate["creation_permitted"] is not False
        ):
            _fail("authority_field", "plan.name_gate")
        gate = NameGate(gate["outcome"], gate["reason"], gate["stop_present"])
    plan = Plan(
        d["plan_id"],
        _member(PlanKind, d["kind"], "plan.kind"),
        _member(PlanState, d["state"], "plan.state"),
        d["state_reason"],
        _target_from_wire(d["target"]),
        d["profile_sha256"],
        d["manifest_sha256"],
        d["pins_sha256"],
        d["desired_sha256"],
        None
        if snap is None
        else SnapshotBinding(
            **_obj(
                snap,
                "plan.snapshot",
                (
                    "actual_sha256",
                    "provenance",
                    "source_ref",
                    "observed_at",
                    "identity_complete",
                    "complete",
                    "overall",
                    "report_sha256",
                ),
            )
        ),
        None if insp is None else _inspection_from(insp),
        gate,
        None if render is None else _render_from(render),
        tuple(_arr(d["pins_scope"], "plan.pins_scope", len(rm.ADMIN_SCOPES))),
        tuple(_arr(d["required_scopes"], "plan.required_scopes", len(rm.ADMIN_SCOPES))),
        tuple(
            _disposition_from(x)
            for x in _arr(d["dispositions"], "plan.dispositions", len(rm.Control))
        ),
        tuple(_step_from(x) for x in _arr(d["steps"], "plan.steps", 40)),
        tuple(
            _point_from(x) for x in _arr(d["binding_points"], "plan.binding_points", 20)
        ),
    )
    if dumps(plan) != raw:
        _fail("not_canonical", "plan")
    return plan


def _inspection_from(d):
    d = _obj(
        d,
        "plan.inspection",
        (
            "outcome",
            "calls",
            "note_codes",
            "credential_class",
            "stop_present",
            "failure_kind",
            "failure_stage",
            "failure_reason",
        ),
    )
    return InspectionBinding(
        d["outcome"],
        d["calls"],
        tuple(_arr(d["note_codes"], "inspection.note_codes", len(_NOTE_CODES))),
        d["credential_class"],
        d["stop_present"],
        d["failure_kind"],
        d["failure_stage"],
        d["failure_reason"],
    )
