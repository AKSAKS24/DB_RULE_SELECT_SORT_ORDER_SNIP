from fastapi import FastAPI, Body
from pydantic import BaseModel
from typing import List, Optional
import re

app = FastAPI(
    title="Rule ORDERBY/SORT — Ensure ORDER BY or SORT after SELECT",
    version="2.0",
)

# ---------------------------------------------------------------------------
# Models (reference style)
# ---------------------------------------------------------------------------
class Finding(BaseModel):
    prog_name: Optional[str] = None
    incl_name: Optional[str] = None
    types: Optional[str] = None
    blockname: Optional[str] = None
    starting_line: Optional[int] = None
    ending_line: Optional[int] = None
    issues_type: Optional[str] = None      # "SelectStarUsage" | "MissingOrderBy" | "MissingSortAfterFAE"
    severity: Optional[str] = None         # always "error"
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None          # full line where issue occurs


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    class_implementation: Optional[str] = ""
    start_line: int = 0
    end_line: int = 0
    code: Optional[str] = ""
    findings: Optional[List[Finding]] = None


# ---------------------------------------------------------------------------
# Regexes for SQL analysis (same logic as original)
# ---------------------------------------------------------------------------
SQL_SELECT_BLOCK_RE = re.compile(
    r"\bSELECT\b(?P<single>\s+SINGLE)?(?P<select>.+?)\bFROM\b\s+(?P<table>\w+)(?P<rest>.*?\.)",
    re.IGNORECASE | re.DOTALL,
)
FOR_ALL_ENTRIES_RE = re.compile(r"\bFOR\s+ALL\s+ENTRIES\b", re.IGNORECASE)
FIELDS_RE = re.compile(r"\b(\w+)\b", re.IGNORECASE)
ORDERBY_RE = re.compile(r"ORDER\s+BY", re.IGNORECASE)
INTO_TABLE_RE = re.compile(r"\bINTO\s+TABLE\s+(?:@DATA\((\w+)\)|(\w+))", re.IGNORECASE)


def make_sort_re(table_name: str):
    return re.compile(rf"\bSORT\s+{re.escape(table_name)}\b.*?\bBY\b", re.IGNORECASE | re.DOTALL)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def get_line_snippet(text: str, start: int, end: int) -> str:
    """
    Return the full line in which the match occurs.
    """
    line_start = text.rfind("\n", 0, start)
    if line_start == -1:
        line_start = 0
    else:
        line_start += 1

    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)

    return text[line_start:line_end]


# ---------------------------------------------------------------------------
# Core SELECT scanner (logic same as original, but emits header-style findings)
# ---------------------------------------------------------------------------
def scan_sql_block_style(unit: Unit) -> List[Finding]:
    code = unit.code or ""
    findings: List[Finding] = []

    base_start = unit.start_line or 0

    for stmt in SQL_SELECT_BLOCK_RE.finditer(code):
        stmt_text = stmt.group(0)
        span = stmt.span()
        start, end = span
        is_single = bool(stmt.group("single"))
        has_fae = FOR_ALL_ENTRIES_RE.search(stmt_text) is not None

        # Raw select list
        select_fields_raw = stmt.group("select")
        if is_single:
            select_fields_raw = re.sub(r"^\s*SINGLE\s+", "", select_fields_raw, flags=re.IGNORECASE)
        # Strip anything after INTO ...
        select_fields_raw = re.sub(
            r"\bINTO\b.+", "", select_fields_raw, flags=re.IGNORECASE | re.DOTALL
        )
        select_fields_raw = re.sub(r"\s+", " ", select_fields_raw).strip()

        # Compute line numbers
        line_in_block = code[:start].count("\n") + 1
        snippet_line = get_line_snippet(code, start, end)
        snippet_line_count = snippet_line.count("\n") + 1

        starting_line_abs = base_start + line_in_block
        ending_line_abs = base_start + line_in_block + snippet_line_count

        # Case 1: SELECT *
        if "*" in select_fields_raw:
            msg = "SELECT * detected. Avoid SELECT * and specify fields explicitly."
            sug = "Replace SELECT * with an explicit field list (all required fields only)."
            findings.append(
                Finding(
                    prog_name=unit.pgm_name,
                    incl_name=unit.inc_name,
                    types=unit.type,
                    blockname=unit.name,
                    starting_line=starting_line_abs,
                    ending_line=ending_line_abs,
                    issues_type="SelectStarUsage",
                    severity="error",
                    message=msg,
                    suggestion=sug,
                    snippet=snippet_line.replace("\n", "\\n"),
                )
            )
            continue

        # Extract field tokens
        fields: List[str] = []
        for tok in FIELDS_RE.findall(select_fields_raw):
            tok_up = tok.upper()
            if tok_up != "DISTINCT":
                fields.append(tok_up)
        # deduplicate preserving order
        fields = list(dict.fromkeys(fields))

        # Determine INTO TABLE <itab> if any
        target_table = None
        m_into = INTO_TABLE_RE.search(stmt_text)
        if m_into:
            target_table = m_into.group(1) or m_into.group(2)

        suggestion: Optional[str] = None
        issue_type: Optional[str] = None
        msg: Optional[str] = None

        # Case 2: SELECT SINGLE — no ORDER BY/SORT rule
        if is_single:
            suggestion = None

        # Case 3: Normal SELECT without FOR ALL ENTRIES
        elif not has_fae:
            if not ORDERBY_RE.search(stmt_text.replace("\n", " ")):
                issue_type = "MissingOrderBy"
                if fields:
                    msg = "SELECT without ORDER BY on the selected fields."
                    suggestion = f"Add ORDER BY {', '.join(fields)} inside the SELECT statement."
                else:
                    msg = "SELECT without ORDER BY. Add ORDER BY on all selected fields."
                    suggestion = "Add ORDER BY with all selected fields inside the SELECT statement."

        # Case 4: SELECT with FOR ALL ENTRIES — require SORT after SELECT
        else:
            # Text after this statement
            after_stmt_text = code[end:]
            # Drop full-line comment lines (starting with '*')
            cleaned_lines = [
                line for line in after_stmt_text.splitlines() if not line.strip().startswith("*")
            ]
            after_stmt_text = "\n".join(cleaned_lines)

            found_sort = False
            if target_table:
                sort_re = make_sort_re(target_table)
                if sort_re.search(after_stmt_text):
                    found_sort = True

            if not found_sort:
                issue_type = "MissingSortAfterFAE"
                if fields and target_table:
                    msg = (
                        f"FOR ALL ENTRIES SELECT into {target_table} without a subsequent SORT BY "
                        f"the selected fields."
                    )
                    suggestion = (
                        f"Add SORT {target_table} BY {', '.join(fields)} immediately after this SELECT."
                    )
                elif target_table:
                    msg = (
                        f"FOR ALL ENTRIES SELECT into {target_table} without a subsequent SORT."
                    )
                    suggestion = (
                        f"Add SORT {target_table} BY all selected fields immediately after this SELECT."
                    )
                else:
                    msg = "FOR ALL ENTRIES SELECT without a subsequent SORT BY selected fields."
                    suggestion = (
                        "Add SORT on the target internal table BY all selected fields "
                        "immediately after this SELECT."
                    )

        if issue_type and suggestion:
            findings.append(
                Finding(
                    prog_name=unit.pgm_name,
                    incl_name=unit.inc_name,
                    types=unit.type,
                    blockname=unit.name,
                    starting_line=starting_line_abs,
                    ending_line=ending_line_abs,
                    issues_type=issue_type,
                    severity="error",
                    message=msg,
                    suggestion=suggestion,
                    snippet=snippet_line.replace("\n", "\\n"),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.post("/remediate-array", response_model=List[Unit])
async def assess_array(units: List[Unit] = Body(...)):
    results: List[Unit] = []
    for u in units:
        fnds = scan_sql_block_style(u)
        if fnds:
            out = Unit(**u.model_dump())
            out.findings = fnds
            results.append(out)
    return results


@app.post("/remediate", response_model=Unit)
async def assess_single(unit: Unit = Body(...)):
    fnds = scan_sql_block_style(unit)
    out = Unit(**unit.model_dump())
    out.findings = fnds if fnds else None
    return out


@app.get("/health")
def health():
    return {"ok": True, "rule": "ORDERBY_SORT", "version": "2.0"}
