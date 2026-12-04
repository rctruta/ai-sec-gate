"""Linear-time structural ReDoS (CWE-1333) analyzer for Python, JS/TS, and backtracking Rust regexes.

Parses regular expression patterns in a single O(len(pattern)) pass without invoking
backtracking regexes, computing exact printable-ASCII + whitespace character sets to
detect:
  1. Exponential O(2^N) star-height >= 2 groups (e.g. `([a-z0-9]+[-_]?)+`, `(a|ab)+`),
  2. Polynomial O(N^2) overlapping adjacent unbounded quantifiers (e.g. `\\s*-?\\s*`), and
  3. Polynomial O(N^2) unanchored leading unbounded scans before literals (e.g. `([^=]+?)==`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import string

PROBE_ALPHABET: frozenset[str] = frozenset(string.printable)
DIGIT_CHARS: frozenset[str] = frozenset(string.digits)
WORD_CHARS: frozenset[str] = frozenset(string.ascii_letters + string.digits + "_")
SPACE_CHARS: frozenset[str] = frozenset(" \t\n\r\x0b\x0c")
HSPACE_CHARS: frozenset[str] = frozenset(" \t")
DOT_CHARS: frozenset[str] = PROBE_ALPHABET - {"\n"}


@dataclass
class _Quant:
    min_rep: int = 1
    max_rep: int | None = 1  # None means unbounded (*, +, {m,})
    possessive: bool = False

    @property
    def is_unbounded_backtracking(self) -> bool:
        return self.max_rep is None and not self.possessive

    @property
    def is_nullable(self) -> bool:
        return self.min_rep == 0


@dataclass
class _Node:
    kind: str  # "atom" | "anchor" | "group"
    chars: frozenset[str] = field(default_factory=frozenset)
    branches: list[list[_Node]] = field(default_factory=list)
    atomic: bool = False
    lookaround: bool = False
    is_backref: bool = False
    anchor_kind: str = ""
    quant: _Quant = field(default_factory=_Quant)

    @property
    def is_nullable(self) -> bool:
        if self.quant.is_nullable or self.kind == "anchor" or self.lookaround:
            return True
        if self.kind == "atom":
            return len(self.chars) == 0
        return any(all(child.is_nullable for child in br) for br in self.branches)

    @property
    def all_chars(self) -> frozenset[str]:
        if self.kind == "anchor" or self.lookaround or self.quant.max_rep == 0:
            return frozenset()
        if self.kind == "atom":
            return self.chars
        acc: set[str] = set()
        for br in self.branches:
            for child in br:
                acc.update(child.all_chars)
        return frozenset(acc)

    @property
    def first_chars(self) -> frozenset[str]:
        if self.kind == "anchor" or self.lookaround or self.quant.max_rep == 0:
            return frozenset()
        if self.kind == "atom":
            return self.chars
        acc: set[str] = set()
        for br in self.branches:
            for child in br:
                acc.update(child.first_chars)
                if not child.is_nullable:
                    break
        return frozenset(acc)

    @property
    def last_chars(self) -> frozenset[str]:
        if self.kind == "anchor" or self.lookaround or self.quant.max_rep == 0:
            return frozenset()
        if self.kind == "atom":
            return self.chars
        acc: set[str] = set()
        for br in self.branches:
            for child in reversed(br):
                acc.update(child.last_chars)
                if not child.is_nullable:
                    break
        return frozenset(acc)


def _escape_chars(esc: str) -> tuple[str, frozenset[str]]:
    if esc in ("b", "B", "A", "Z", "z"):
        return ("anchor", frozenset())
    if esc == "d":
        return ("atom", DIGIT_CHARS)
    if esc == "D":
        return ("atom", PROBE_ALPHABET - DIGIT_CHARS)
    if esc == "w":
        return ("atom", WORD_CHARS)
    if esc == "W":
        return ("atom", PROBE_ALPHABET - WORD_CHARS)
    if esc == "s":
        return ("atom", SPACE_CHARS)
    if esc == "S":
        return ("atom", PROBE_ALPHABET - SPACE_CHARS)
    if esc == "t":
        return ("atom", frozenset("\t"))
    if esc == "n":
        return ("atom", frozenset("\n"))
    if esc == "r":
        return ("atom", frozenset("\r"))
    return ("atom", frozenset([esc]))


def _parse_char_class(pattern: str, start: int) -> tuple[frozenset[str], int]:
    """Parse `[...]` starting right after `[` and return (matched_chars, next_index)."""
    n = len(pattern)
    i = start
    negated = False
    if i < n and pattern[i] == "^":
        negated = True
        i += 1

    chars: set[str] = set()
    first = True
    prev_lit: str | None = None

    while i < n:
        ch = pattern[i]
        if ch == "]" and not first:
            i += 1
            break
        first = False

        if ch == "-" and prev_lit is not None and i + 1 < n and pattern[i + 1] != "]":
            i += 1
            end_ch = pattern[i]
            if end_ch == "\\" and i + 1 < n:
                i += 1
                _, esc_set = _escape_chars(pattern[i])
                if len(esc_set) == 1:
                    end_ch = next(iter(esc_set))
                else:
                    chars.add("-")
                    chars.update(esc_set)
                    prev_lit = None
                    i += 1
                    continue
            lo, hi = ord(prev_lit), ord(end_ch)
            if lo <= hi:
                for code in range(max(0, lo), min(127, hi) + 1):
                    c = chr(code)
                    if c in PROBE_ALPHABET:
                        chars.add(c)
            prev_lit = None
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            i += 1
            _, esc_set = _escape_chars(pattern[i])
            chars.update(esc_set)
            prev_lit = next(iter(esc_set)) if len(esc_set) == 1 else None
            i += 1
            continue

        chars.add(ch)
        prev_lit = ch
        i += 1

    matched = (PROBE_ALPHABET - chars) if negated else frozenset(chars)
    return matched, i


def _parse_quantifier(pattern: str, idx: int) -> tuple[_Quant | None, int]:
    n = len(pattern)
    if idx >= n:
        return None, idx
    ch = pattern[idx]
    if ch == "*":
        q = _Quant(0, None)
        idx += 1
    elif ch == "+":
        q = _Quant(1, None)
        idx += 1
    elif ch == "?":
        q = _Quant(0, 1)
        idx += 1
    elif ch == "{":
        j = idx + 1
        while j < n and (pattern[j].isdigit() or pattern[j] in (",", " ")):
            j += 1
        if j < n and pattern[j] == "}" and j > idx + 1:
            body = pattern[idx + 1 : j].replace(" ", "")
            if "," in body:
                lo_s, hi_s = body.split(",", 1)
                if not lo_s.isdigit() or len(lo_s) > 6 or (hi_s and (not hi_s.isdigit() or len(hi_s) > 6)):
                    return None, idx
                q = _Quant(int(lo_s), int(hi_s) if hi_s else None)
            elif body.isdigit() and len(body) <= 6:
                val = int(body)
                q = _Quant(val, val)
            else:
                return None, idx
            idx = j + 1
        else:
            return None, idx
    else:
        return None, idx

    # Modifier: `+` = possessive (safe, non-backtracking!), `?` = lazy (still backtracks!)
    if idx < n and pattern[idx] == "+":
        q.possessive = True
        idx += 1
    elif idx < n and pattern[idx] == "?":
        idx += 1
    return q, idx


def _parse_regex(pattern: str) -> _Node:
    root = _Node(kind="group", branches=[[]])
    stack: list[_Node] = [root]
    captured_groups: list[_Node] = []
    n = len(pattern)
    i = 0

    while i < n and len(stack) <= 64:
        ch = pattern[i]
        cur_seq = stack[-1].branches[-1]

        if ch == "\\":
            if i + 1 < n:
                esc_ch = pattern[i + 1]
                if "1" <= esc_ch <= "9":
                    grp_idx = int(esc_ch) - 1
                    ref_chars = captured_groups[grp_idx].all_chars if grp_idx < len(captured_groups) else PROBE_ALPHABET
                    node = _Node(kind="atom", chars=ref_chars, is_backref=True)
                else:
                    kind, cset = _escape_chars(esc_ch)
                    node = _Node(kind=kind, chars=cset, anchor_kind=esc_ch if kind == "anchor" else "")
                i += 2
            else:
                node = _Node(kind="atom", chars=frozenset("\\"))
                i += 1
            q, i = _parse_quantifier(pattern, i)
            if q and node.kind != "anchor":
                node.quant = q
            cur_seq.append(node)
            continue

        if ch == "[":
            cset, i = _parse_char_class(pattern, i + 1)
            node = _Node(kind="atom", chars=cset)
            q, i = _parse_quantifier(pattern, i)
            if q:
                node.quant = q
            cur_seq.append(node)
            continue

        if ch in ("^", "$"):
            cur_seq.append(_Node(kind="anchor", anchor_kind=ch))
            i += 1
            continue

        if ch == ".":
            node = _Node(kind="atom", chars=DOT_CHARS)
            i += 1
            q, i = _parse_quantifier(pattern, i)
            if q:
                node.quant = q
            cur_seq.append(node)
            continue

        if ch == "(":
            atomic = False
            lookaround = False
            capturing = True
            i += 1
            if i < n and pattern[i] == "?":
                if pattern.startswith("?>", i):
                    atomic = True
                    capturing = False
                    i += 2
                elif pattern.startswith(("?=", "?!", "?<=", "?<!"), i):
                    lookaround = True
                    capturing = False
                    i += 3 if pattern.startswith(("?<=", "?<!"), i) else 2
                elif pattern.startswith("?:", i):
                    capturing = False
                    i += 2
                elif pattern.startswith("?P<", i) or pattern.startswith("?<", i):
                    end_gt = pattern.find(">", i)
                    i = (end_gt + 1) if end_gt != -1 else (i + 2)
                else:
                    # Inline flags like `(?i)` or `(?m:...)`
                    capturing = False
                    j = i + 1
                    while j < n and pattern[j] in "aiLmsux-":
                        j += 1
                    if j < n and pattern[j] == ")":
                        i = j + 1
                        continue
                    if j < n and pattern[j] == ":":
                        i = j + 1
            grp = _Node(kind="group", branches=[[]], atomic=atomic, lookaround=lookaround)
            if capturing:
                captured_groups.append(grp)
            stack.append(grp)
            continue

        if ch == "|" and len(stack) >= 1:
            stack[-1].branches.append([])
            i += 1
            continue

        if ch == ")":
            i += 1
            if len(stack) > 1:
                grp = stack.pop()
                q, i = _parse_quantifier(pattern, i)
                if q and not grp.lookaround:
                    grp.quant = q
                stack[-1].branches[-1].append(grp)
            continue

        node = _Node(kind="atom", chars=frozenset([ch]))
        i += 1
        q, i = _parse_quantifier(pattern, i)
        if q:
            node.quant = q
        cur_seq.append(node)

    while len(stack) > 1:
        grp = stack.pop()
        stack[-1].branches[-1].append(grp)
    return root


def _contains_unbounded_backtracking(node: _Node) -> _Node | None:
    if node.lookaround or node.atomic:
        return None
    if node.quant.is_unbounded_backtracking:
        return node
    if node.kind == "group":
        for br in node.branches:
            for child in br:
                hit = _contains_unbounded_backtracking(child)
                if hit is not None:
                    return hit
    return None


def _check_group_star_height(grp: _Node) -> str | None:
    """Detect exponential O(2^N) ReDoS inside an unbounded non-possessive/non-atomic group."""
    if not grp.quant.is_unbounded_backtracking or grp.atomic or grp.lookaround:
        return None

    # 1. Nested unbounded quantifier without a required disjoint separator
    for br in grp.branches:
        for idx, child in enumerate(br):
            inner = _contains_unbounded_backtracking(child)
            if inner is None:
                continue
            before = br[:idx]
            after = br[idx + 1 :]
            before_nullable = all(n.is_nullable for n in before)
            after_nullable = all(n.is_nullable for n in after)
            if before_nullable and after_nullable:
                return (
                    "Exponential O(2^N) ReDoS: unbounded quantifier nested inside a repeatable group "
                    "without a required non-overlapping separator."
                )
            # Even if a separator exists, if every required separator overlaps inner's charset, still O(2^N)!
            req_seps = [n for n in before + after if not n.is_nullable and n.kind != "anchor"]
            if req_seps and all(bool(sep.all_chars & inner.all_chars) for sep in req_seps):
                return (
                    "Exponential O(2^N) ReDoS: repeatable group separator overlaps the inner repeated character class."
                )

    # 2. Ambiguous alternation branches sharing starting characters inside repeatable group (e.g. `(a|ab)+`, `(\w+|\d+)+`)
    if len(grp.branches) >= 2:
        seen_first: set[str] = set()
        for br in grp.branches:
            br_first: set[str] = set()
            for child in br:
                br_first.update(child.first_chars)
                if not child.is_nullable:
                    break
            if seen_first & br_first:
                return (
                    "Exponential O(2^N) ReDoS: alternation branches with overlapping prefixes inside a repeatable group."
                )
            seen_first.update(br_first)

    return None


def _seq_has_unanchored_leading_scan(seq: list[_Node]) -> bool:
    if not seq:
        return False
    first = seq[0]
    if first.kind == "anchor" or first.lookaround or first.atomic:
        return False
    if first.kind == "group":
        if first.quant.is_unbounded_backtracking and len(first.all_chars) >= 2:
            return True
        if any(_seq_has_unanchored_leading_scan(br) for br in first.branches):
            return True
    if first.quant.is_unbounded_backtracking and len(first.all_chars) >= 2:
        return True
    if (
        len(seq) >= 2
        and len(first.all_chars) >= 2
        and seq[1].quant.is_unbounded_backtracking
        and not seq[1].atomic
        and bool(first.all_chars & seq[1].all_chars)
    ):
        return True
    return False


def _tail_has_unbounded_backtracking(node: _Node) -> bool:
    """Return True if `node` itself or the trailing element of any branch is unbounded-backtracking."""
    if node.atomic or node.lookaround:
        return False
    if node.quant.is_unbounded_backtracking:
        return True
    if node.kind == "group":
        for br in node.branches:
            for child in reversed(br):
                if _tail_has_unbounded_backtracking(child):
                    return True
                if not child.is_nullable:
                    break
    return False


def _head_has_unbounded_backtracking(node: _Node) -> bool:
    """Return True if `node` itself or the leading element of any branch is unbounded-backtracking."""
    if node.atomic or node.lookaround:
        return False
    if node.quant.is_unbounded_backtracking:
        return True
    if node.kind == "group":
        for br in node.branches:
            for child in br:
                if _head_has_unbounded_backtracking(child):
                    return True
                if not child.is_nullable:
                    break
    return False


def _check_sequence_polynomial(
    seq: list[_Node],
    *,
    is_top_level: bool,
    anchored_start: bool = False,
) -> str | None:
    """Detect O(N^2) overlapping adjacent unbounded quantifiers or unanchored leading scans."""
    # 1. Overlapping adjacent unbounded non-possessive quantifiers (separated only by nullable tokens)
    for i, left in enumerate(seq):
        if not _tail_has_unbounded_backtracking(left):
            continue
        left_chars = left.last_chars
        if not left_chars:
            continue
        for j in range(i + 1, len(seq)):
            right = seq[j]
            if right.kind == "anchor" and right.anchor_kind in ("b", "B", "^", "$", "A", "Z"):
                break
            if _head_has_unbounded_backtracking(right):
                has_trailing_constraint = (j + 1 < len(seq)) or not is_top_level or right.is_backref
                if has_trailing_constraint and (left_chars & right.first_chars):
                    return (
                        "Polynomial O(N^2) ReDoS: adjacent unbounded quantifiers have overlapping character classes "
                        "(use possessive `*+`/`++` or a required non-overlapping delimiter)."
                    )
            if not right.is_nullable:
                break

    # 2. Top-level unanchored leading unbounded scan followed by required tail (e.g. `([^=]+?)==`, `([a-z]+)\(`)
    if is_top_level and not anchored_start and len(seq) >= 2:
        has_required_tail = any(not n.is_nullable and n.kind != "anchor" for n in seq[1:])
        if has_required_tail and _seq_has_unanchored_leading_scan(seq):
            return (
                "Polynomial O(N^2) ReDoS: unanchored leading unbounded repetition retries from every character offset "
                "on long lines (anchor with `^` / `\\b` or use possessive `*+`/`++`)."
            )

    return None


def _strip_verbose_pattern(pattern: str) -> str:
    """Strip unescaped whitespace and `# ...` comments outside `[...]` for re.VERBOSE / (?x)."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    class_first = False
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(pattern[i : i + 2])
            i += 2
            class_first = False
            continue
        if in_class:
            out.append(ch)
            if ch == "]" and not class_first:
                in_class = False
            class_first = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_first = True
            out.append(ch)
            i += 1
            continue
        if ch == "#":
            while i < n and pattern[i] != "\n":
                i += 1
            continue
        if ch in " \t\n\r\x0b\x0c":
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_inline_verbose(pattern: str) -> bool:
    if not pattern.startswith("(?"):
        return False
    close = pattern.find(")")
    if close <= 2:
        return False
    flags = pattern[2:close].split("-", 1)[0]
    return "x" in flags and all(c in "aiLmsux" for c in flags)


def analyze_regex_redos(
    pattern: str,
    *,
    anchored_start: bool = False,
    verbose: bool = False,
) -> str | None:
    """Return a ReDoS vulnerability description if `pattern` exhibits CWE-1333 backtracking, else None."""
    if not pattern or len(pattern) > 8192:
        return None
    if verbose or _has_inline_verbose(pattern):
        pattern = _strip_verbose_pattern(pattern)
        if not pattern:
            return None
    root = _parse_regex(pattern)

    def _walk(node: _Node, *, top: bool) -> str | None:
        if node.kind == "group":
            if not top:
                hit = _check_group_star_height(node)
                if hit:
                    return hit
            if node.atomic:
                return None
            for br in node.branches:
                seq_hit = _check_sequence_polynomial(
                    br,
                    is_top_level=top,
                    anchored_start=anchored_start if top else False,
                )
                if seq_hit:
                    return seq_hit
                for child in br:
                    child_hit = _walk(child, top=False)
                    if child_hit:
                        return child_hit
        return None

    return _walk(root, top=True)
