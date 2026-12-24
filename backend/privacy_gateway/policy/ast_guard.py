"""Strict sqlglot AST allowlist. Regex blocklists are not used."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.classification import is_queryable, query_block_reason
from privacy_gateway.policy.loader import Policy
from privacy_gateway.policy.models import TablePolicy

SUPPORTED_DIALECTS = {"snowflake", "postgres", "postgresql", "tsql", "duckdb"}

_WRITE_NODES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.Merge,
    exp.Command,
    exp.TruncateTable,
    exp.Grant,
    exp.Copy,
    exp.Analyze,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Use,
    exp.Set,
)

_PHI_FORBIDDEN = (
    exp.With,
    exp.CTE,
    exp.Subquery,
    exp.Union,
    exp.Intersect,
    exp.Except,
    exp.Window,
    exp.Lateral,
    exp.Unnest,
    exp.Pivot,
    exp.Qualify,
    exp.Join,
    exp.Values,
    exp.Into,
    exp.Lock,
)

_DATE_TRUNC_FUNCS = {
    "date_trunc",
    "datetrunc",
    "timestamp_trunc",
    "datepart",
    "year",
    "month",
    "quarter",
    "week",
}

_SAFE_FILTER_FUNCS = {
    "date_trunc",
    "datetrunc",
    "timestamp_trunc",
    "year",
    "month",
    "quarter",
    "week",
    "cast",
    "try_cast",
    "lower",
    "upper",
    "coalesce",
}


def normalize_dialect(dialect: str | None, default: str = "postgres") -> str:
    value = (dialect or default).strip().lower()
    if value in {"postgresql", "psql"}:
        return "postgres"
    if value in {"mssql", "sqlserver"}:
        return "tsql"
    if value not in SUPPORTED_DIALECTS and value != "duckdb":
        raise PolicyViolation(
            f"Unsupported SQL dialect '{dialect}'. Use snowflake, postgres, or tsql."
        )
    return "postgres" if value == "postgresql" else value


def _ident(value: str | None) -> str:
    if not value:
        return ""
    return value.replace('"', "").replace("[", "").replace("]", "").strip()


def _col_name(column: exp.Column) -> str:
    return _ident(column.name)


@dataclass
class GuardResult:
    allowed: bool
    mode: str
    dialect: str
    original_sql: str
    rewritten_sql: str
    table: TablePolicy
    phi: bool
    passthrough: bool
    k: int | None
    decision: str
    reason: str
    injected_k: bool = False
    hidden_k_alias: str | None = None
    hidden_entity_key: str | None = None
    select_aliases: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "mode": self.mode,
            "dialect": self.dialect,
            "rewritten_sql": self.rewritten_sql,
            "table": self.table.table,
            "phi": self.phi,
            "passthrough": self.passthrough,
            "k": self.k,
            "decision": self.decision,
            "reason": self.reason,
            "injected_k": self.injected_k,
            "notes": self.notes,
        }


class SqlGuard:
    def __init__(self, policy: Policy, source_database: str | None = None) -> None:
        self.policy = policy
        self.source_database = source_database

    def analyze(self, sql: str, *, mode: str, dialect: str | None = None) -> GuardResult:
        dialect_name = normalize_dialect(dialect, self.policy.document.dialect_default)
        statement = self._parse_single(sql, dialect_name)
        self._reject_writes(statement)
        if not isinstance(statement, exp.Select):
            # WITH ... SELECT parses as Select with With arg; still a Select.
            if isinstance(statement, exp.Union):
                raise PolicyViolation("UNION queries are not allowed.")
            raise PolicyViolation("Only a single SELECT statement is allowed.")

        tables = list(statement.find_all(exp.Table))
        if not tables:
            raise PolicyViolation("SELECT must reference an allowlisted table.")
        table_policy = self._resolve_tables(tables)

        if mode == "mode1":
            return self._guard_mode1(sql, statement, table_policy, dialect_name)
        if mode == "mode2":
            return self._guard_mode2(sql, statement, table_policy, dialect_name)
        raise PolicyViolation(f"Unknown query mode '{mode}'.")

    def _parse_single(self, sql: str, dialect: str) -> exp.Expression:
        if not sql or not sql.strip():
            raise PolicyViolation("SQL is empty.")
        try:
            statements = sqlglot.parse(sql, read=dialect)
        except ParseError as exc:
            raise PolicyViolation(f"SQL failed to parse under dialect '{dialect}'.") from exc
        statements = [s for s in statements if s is not None]
        if len(statements) != 1:
            raise PolicyViolation("Exactly one SQL statement is allowed.")
        return statements[0]

    def _reject_writes(self, statement: exp.Expression) -> None:
        if isinstance(statement, _WRITE_NODES):
            raise PolicyViolation("DDL/DML and administrative statements are blocked.")
        for node_type in _WRITE_NODES:
            if statement.find(node_type):
                raise PolicyViolation("DDL/DML and administrative statements are blocked.")

    def _resolve_tables(self, tables: Iterable[exp.Table]) -> TablePolicy:
        resolved: list[TablePolicy] = []
        for table in tables:
            catalog = _ident(table.catalog)
            schema = _ident(table.db)
            name = _ident(table.name)
            resolved.append(
                self.policy.resolve_table(
                    catalog or None,
                    schema or None,
                    name,
                    source_database=self.source_database,
                )
            )
        unique = {(t.database, t.schema_name, t.table) for t in resolved}
        if len(unique) != 1:
            raise PolicyViolation(
                "Queries may reference only one allowlisted table. Joins are blocked."
            )
        return resolved[0]

    def _guard_mode1(
        self,
        sql: str,
        statement: exp.Select,
        table: TablePolicy,
        dialect: str,
    ) -> GuardResult:
        if not table.mode1:
            raise PolicyViolation(f"Mode 1 is not enabled for {table.table}.")

        if table.passthrough or not table.phi:
            self._assert_passthrough_select(statement, table)
            rewritten_select = self._rewrite_star_to_queryable(statement, table)
            rewritten = rewritten_select.sql(dialect=dialect)
            return GuardResult(
                allowed=True,
                mode="mode1",
                dialect=dialect,
                original_sql=sql,
                rewritten_sql=rewritten,
                table=table,
                phi=False,
                passthrough=True,
                k=None,
                decision="allowed",
                reason="Non-PHI pass-through SELECT permitted.",
            )

        rules = self.policy.document.mode1
        self._assert_phi_mode1_shape(statement, rules)
        self._assert_no_star(statement)
        self._assert_columns_known(statement, table)
        self._assert_no_windows(statement)
        self._assert_aggregates_only(statement, table)
        self._assert_safe_filters(statement, table)
        self._assert_safe_grouping(statement, table)
        self._assert_no_limit_bypass(statement)

        k = table.k or self.policy.default_k
        rewritten_ast, hidden = self._inject_k(statement, table, k)
        rewritten_sql = rewritten_ast.sql(dialect=dialect)
        aliases = self._select_aliases(rewritten_ast)
        return GuardResult(
            allowed=True,
            mode="mode1",
            dialect=dialect,
            original_sql=sql,
            rewritten_sql=rewritten_sql,
            table=table,
            phi=True,
            passthrough=False,
            k=k,
            decision="rewritten",
            reason=f"Mode 1 aggregate accepted; k-anonymity k={k} enforced.",
            injected_k=True,
            hidden_k_alias=hidden,
            select_aliases=aliases,
            notes=[
                "HAVING COUNT(DISTINCT entity key) >= k injected.",
                "Groups below k are dropped after execution.",
            ],
        )

    def _guard_mode2(
        self,
        sql: str,
        statement: exp.Select,
        table: TablePolicy,
        dialect: str,
    ) -> GuardResult:
        if table.passthrough or not table.phi:
            if not table.mode1:
                raise PolicyViolation(f"Table {table.table} is not queryable.")
            self._assert_passthrough_select(statement, table)
            rewritten_select = self._rewrite_star_to_queryable(statement, table)
            return GuardResult(
                allowed=True,
                mode="mode2",
                dialect=dialect,
                original_sql=sql,
                rewritten_sql=rewritten_select.sql(dialect=dialect),
                table=table,
                phi=False,
                passthrough=True,
                k=None,
                decision="allowed",
                reason="Non-PHI pass-through SELECT permitted in Mode 2.",
            )
        if not table.mode2:
            raise PolicyViolation(f"Mode 2 is not enabled for {table.table}.")
        if statement.find(exp.With) or statement.find(exp.CTE):
            raise PolicyViolation("CTEs are not allowed.")
        if statement.find(exp.Subquery):
            raise PolicyViolation("Subqueries are not allowed.")
        if statement.find(exp.Union) or statement.find(exp.Intersect) or statement.find(exp.Except):
            raise PolicyViolation("UNION/INTERSECT/EXCEPT queries are not allowed.")
        if statement.find(exp.Window):
            raise PolicyViolation("Window functions are not allowed.")
        if statement.find(exp.Join):
            raise PolicyViolation("Joins are not allowed.")
        self._assert_columns_known(statement, table, allow_star=True)
        rewritten_select = self._rewrite_star_to_queryable(statement, table)
        rewritten_select, hidden_entity = self._ensure_mode2_entity_key(rewritten_select, table)
        max_rows = self.policy.document.mode2.max_rows
        limited = self._cap_limit(rewritten_select, max_rows)
        notes = ["Direct identifiers are stripped after execution."]
        if hidden_entity:
            notes.append("Entity key fetched inside the gateway for human decode enrichment.")
        return GuardResult(
            allowed=True,
            mode="mode2",
            dialect=dialect,
            original_sql=sql,
            rewritten_sql=limited.sql(dialect=dialect),
            table=table,
            phi=True,
            passthrough=False,
            k=None,
            decision="allowed",
            reason="Mode 2 row-level query accepted; identifiers will be tokenized.",
            hidden_entity_key=hidden_entity,
            notes=notes,
        )

    def _assert_passthrough_select(self, statement: exp.Select, table: TablePolicy) -> None:
        if statement.find(exp.With) or statement.find(exp.CTE):
            raise PolicyViolation("CTEs are not allowed.")
        if statement.find(exp.Subquery):
            raise PolicyViolation("Subqueries are not allowed.")
        if statement.find(exp.Union):
            raise PolicyViolation("UNION queries are not allowed.")
        if statement.find(exp.Join):
            raise PolicyViolation("Joins are not allowed.")
        self._assert_columns_known(statement, table, allow_star=True)

    def _rewrite_star_to_queryable(self, statement: exp.Select, table: TablePolicy) -> exp.Select:
        stars = [
            star
            for star in statement.find_all(exp.Star)
            if not isinstance(star.parent, exp.Count)
        ]
        if not stars:
            return statement
        approved = [column for column in table.columns if is_queryable(table, column)]
        if not approved:
            raise PolicyViolation(
                f"Table {table.table} has no approved columns available for query. "
                "Review Safe Harbor classifications before running SELECT *.",
                details={"table": table.table},
            )
        clone = statement.copy()
        clone.set(
            "expressions",
            [exp.column(column, quoted=True) for column in approved],
        )
        return clone

    def _assert_phi_mode1_shape(self, statement: exp.Select, rules: Any) -> None:
        if rules.reject_ctes and (statement.args.get("with") or statement.find(exp.With) or statement.find(exp.CTE)):
            raise PolicyViolation("CTEs are not allowed on PHI tables in Mode 1.")
        if rules.reject_subqueries and statement.find(exp.Subquery):
            raise PolicyViolation("Subqueries are not allowed on PHI tables in Mode 1.")
        if rules.reject_unions and (
            statement.find(exp.Union) or statement.find(exp.Intersect) or statement.find(exp.Except)
        ):
            raise PolicyViolation("UNION/INTERSECT/EXCEPT queries are not allowed on PHI tables.")
        if rules.reject_windows and statement.find(exp.Window):
            raise PolicyViolation("Window functions are not allowed on PHI tables.")
        if statement.find(exp.Join) or statement.find(exp.Lateral):
            raise PolicyViolation("Joins and lateral views are not allowed on PHI tables.")
        if statement.find(exp.Qualify) or statement.find(exp.Pivot):
            raise PolicyViolation("QUALIFY/PIVOT are not allowed on PHI tables.")
        if statement.find(exp.Distinct) and not self._has_aggregate(statement):
            raise PolicyViolation("SELECT DISTINCT without aggregation is a row-level query.")

    def _assert_no_star(self, statement: exp.Select) -> None:
        for star in statement.find_all(exp.Star):
            parent = star.parent
            if isinstance(parent, exp.Count):
                continue
            raise PolicyViolation("SELECT * is blocked on PHI tables.")

    def _assert_no_windows(self, statement: exp.Select) -> None:
        if statement.find(exp.Window):
            raise PolicyViolation("Window functions are not allowed on PHI tables.")

    def _assert_columns_known(
        self, statement: exp.Select, table: TablePolicy, *, allow_star: bool = False
    ) -> None:
        known = table.column_set()
        for star in statement.find_all(exp.Star):
            if isinstance(star.parent, exp.Count):
                continue
            if not allow_star:
                raise PolicyViolation("SELECT * is blocked on PHI tables.")
        for column in statement.find_all(exp.Column):
            name = _col_name(column)
            if not name or name == "*":
                continue
            # Allow hidden alias references in ORDER BY / HAVING after rewrite? Checked before rewrite.
            if name.lower() not in known and name.lower() not in {
                a.lower() for a in self._select_aliases(statement)
            }:
                raise PolicyViolation(
                    f"Column '{name}' is not allowlisted on {table.table}.",
                    details={"column": name, "table": table.table},
                )
            if name.lower() in known:
                reason = query_block_reason(table, name)
                if reason:
                    item_status = None
                    classifications = table.column_classifications or {}
                    for col_name, item in classifications.items():
                        if col_name.lower() == name.lower():
                            item_status = item.status
                            break
                    raise PolicyViolation(
                        reason,
                        details={
                            "column": name,
                            "table": table.table,
                            "status": item_status,
                            "action": "Review the column in Schema & Classification, then approve it.",
                        },
                    )

    def _has_aggregate(self, statement: exp.Select) -> bool:
        return any(isinstance(node, exp.AggFunc) for node in statement.walk())

    def _assert_aggregates_only(self, statement: exp.Select, table: TablePolicy) -> None:
        group = statement.args.get("group")
        has_agg = self._has_aggregate(statement)
        if not has_agg and not group:
            raise PolicyViolation(
                "Ungrouped row-level queries are blocked on PHI tables in Mode 1."
            )
        if not has_agg:
            raise PolicyViolation(
                "Mode 1 PHI queries must use approved aggregate functions."
            )

        allowed = {name.upper() for name in self.policy.document.mode1.allowed_aggregates}
        for agg in statement.find_all(exp.AggFunc):
            name = agg.sql_name().upper() if hasattr(agg, "sql_name") else type(agg).__name__.upper()
            # sqlglot uses Count, Sum, Avg, Min, Max, Anonymous
            simple = type(agg).__name__.upper()
            if simple not in allowed and name not in allowed:
                raise PolicyViolation(f"Aggregate '{simple}' is not on the Mode 1 allowlist.")
            self._assert_aggregate_args(agg, table)

        # Every projection must be an aggregate, a grouped expression, or a date trunc of a grouped date.
        group_sql = set()
        if group:
            for expression in group.expressions:
                group_sql.add(expression.sql().lower())
                if isinstance(expression, exp.Column):
                    group_sql.add(_col_name(expression).lower())

        for projection in statement.expressions:
            inner = projection.this if isinstance(projection, exp.Alias) else projection
            if self._projection_safe(inner, table, group_sql):
                continue
            raise PolicyViolation(
                "Mode 1 projections must be aggregates or grouped non-identifier columns."
            )

        # Block selecting entity keys or direct identifiers even if grouped.
        for projection in statement.expressions:
            inner = projection.this if isinstance(projection, exp.Alias) else projection
            if isinstance(inner, exp.Column):
                name = _col_name(inner)
                if name.lower() in table.identifier_set():
                    raise PolicyViolation(
                        f"Identifier column '{name}' cannot leave the warehouse in Mode 1."
                    )
                if name.lower() in table.date_set():
                    raise PolicyViolation(
                        f"Exact date column '{name}' cannot leave the warehouse in Mode 1. "
                        "Group by DATE_TRUNC month/quarter/year instead."
                    )

    def _projection_safe(self, node: exp.Expression, table: TablePolicy, group_sql: set[str]) -> bool:
        if isinstance(node, exp.AggFunc):
            return True
        if isinstance(node, exp.Literal):
            return True
        if isinstance(node, exp.Column):
            name = _col_name(node).lower()
            return name in group_sql and name not in table.identifier_set() and name not in table.date_set()
        if self._is_date_trunc(node):
            return node.sql().lower() in group_sql or True
        if isinstance(node, (exp.Cast, exp.Anonymous, exp.Func)):
            return all(
                self._projection_safe(child, table, group_sql)
                for child in node.iter_expressions()
            ) or self._is_date_trunc(node)
        if isinstance(node, (exp.Add, exp.Sub, exp.Mul, exp.Div, exp.Paren)):
            return all(
                self._projection_safe(child, table, group_sql)
                for child in node.iter_expressions()
            )
        return False

    def _assert_aggregate_args(self, agg: exp.AggFunc, table: TablePolicy) -> None:
        simple = type(agg).__name__.upper()
        for column in agg.find_all(exp.Column):
            name = _col_name(column)
            if name.lower() not in table.column_set():
                raise PolicyViolation(f"Column '{name}' is not allowlisted on {table.table}.")
            if simple in {"MIN", "MAX"} and (
                name.lower() in table.date_set() or name.lower() in table.identifier_set()
            ):
                raise PolicyViolation(
                    f"{simple} on '{name}' would leak an individual date or identifier."
                )
            if simple in {"SUM", "AVG"} and name.lower() not in {
                c.lower() for c in table.measure_columns
            }:
                raise PolicyViolation(
                    f"{simple} is allowed only on measure columns, not '{name}'."
                )
        # LISTAGG / ARRAY_AGG already rejected as non-allowlisted aggregates.
        if isinstance(agg, exp.Count):
            # COUNT(*) and COUNT(col) and COUNT(DISTINCT PatientId) are OK.
            return

    def _assert_safe_filters(self, statement: exp.Select, table: TablePolicy) -> None:
        where = statement.args.get("where")
        if not where:
            return
        rules = self.policy.document.mode1
        for column in where.find_all(exp.Column):
            name = _col_name(column)
            lowered = name.lower()
            if rules.reject_entity_filters and table.entity_key and lowered == table.entity_key.lower():
                raise PolicyViolation(
                    "Filters on the entity key are blocked (single-entity / narrow-filter bypass)."
                )
            if rules.reject_entity_filters and lowered in {k.lower() for k in table.entity_id_columns}:
                raise PolicyViolation(
                    f"Filters on identifier '{name}' are blocked (single-entity bypass)."
                )
            if rules.reject_identifier_filters and lowered in {
                c.lower() for c in table.direct_identifiers
            }:
                raise PolicyViolation(
                    f"Filters on direct identifier '{name}' are blocked."
                )
        # Block IN / EQ on identifiers even through functions like LOWER(name).
        for node in where.walk():
            if isinstance(node, (exp.EQ, exp.In, exp.Like, exp.ILike, exp.Is)):
                for column in node.find_all(exp.Column):
                    lowered = _col_name(column).lower()
                    if lowered in table.identifier_set():
                        raise PolicyViolation(
                            "Narrow identifier predicates are blocked on PHI tables."
                        )

    def _assert_safe_grouping(self, statement: exp.Select, table: TablePolicy) -> None:
        group = statement.args.get("group")
        if not group:
            return
        allowed_group = {c.lower() for c in table.groupable_columns}
        for expression in group.expressions:
            if isinstance(expression, exp.Column):
                name = _col_name(expression)
                if name.lower() in table.identifier_set():
                    raise PolicyViolation(
                        f"Grouping by identifier '{name}' would emit one row per entity."
                    )
                if name.lower() in table.date_set():
                    raise PolicyViolation(
                        f"Grouping by exact date '{name}' is blocked. Use DATE_TRUNC."
                    )
                if name.lower() not in allowed_group:
                    raise PolicyViolation(
                        f"Column '{name}' is not an approved grouping dimension."
                    )
            elif self._is_date_trunc(expression):
                cols = list(expression.find_all(exp.Column))
                if not cols or any(_col_name(c).lower() not in table.date_set() for c in cols):
                    raise PolicyViolation("DATE_TRUNC grouping is allowed only on date columns.")
                unit = self._trunc_unit(expression)
                allowed_units = {u.lower() for u in self.policy.document.mode1.date_trunc_units}
                if unit and unit.lower() not in allowed_units:
                    raise PolicyViolation(
                        f"DATE_TRUNC unit '{unit}' is too fine-grained for Mode 1."
                    )
            else:
                raise PolicyViolation("Unsupported GROUP BY expression on a PHI table.")

    def _assert_no_limit_bypass(self, statement: exp.Select) -> None:
        limit = statement.args.get("limit")
        group = statement.args.get("group")
        if limit is not None and not group and not self._has_aggregate(statement):
            raise PolicyViolation("LIMIT on ungrouped PHI rows is blocked.")

    def _is_date_trunc(self, node: exp.Expression) -> bool:
        if isinstance(node, (exp.DateTrunc, exp.TimestampTrunc)):
            return True
        if isinstance(node, (exp.Year, exp.Month, exp.Quarter, exp.Week)):
            return True
        name = ""
        if isinstance(node, exp.Anonymous):
            name = str(node.this).lower()
        elif isinstance(node, exp.Func):
            name = node.sql_name().lower() if hasattr(node, "sql_name") else type(node).__name__.lower()
        return name in _DATE_TRUNC_FUNCS

    def _trunc_unit(self, node: exp.Expression) -> str | None:
        if isinstance(node, exp.DateTrunc):
            unit = node.args.get("unit")
            if unit is not None:
                return str(unit.this if hasattr(unit, "this") else unit).strip("'\"").lower()
        if isinstance(node, exp.Anonymous) and node.expressions:
            first = node.expressions[0]
            if isinstance(first, exp.Literal):
                return str(first.this).lower()
        if isinstance(node, exp.Year):
            return "year"
        if isinstance(node, exp.Month):
            return "month"
        if isinstance(node, exp.Quarter):
            return "quarter"
        if isinstance(node, exp.Week):
            return "week"
        return None

    def _inject_k(
        self, statement: exp.Select, table: TablePolicy, k: int
    ) -> tuple[exp.Select, str]:
        if not table.entity_key:
            raise PolicyViolation(f"PHI table {table.table} is missing entity_key in the policy.")
        entity = table.entity_key
        hidden = "_gateway_k_count"
        clone = statement.copy()

        k_expr = exp.alias_(
            exp.Count(this=exp.Distinct(expressions=[exp.column(entity, quoted=True)])),
            hidden,
            quoted=True,
        )
        clone.append("expressions", k_expr)

        k_predicate = exp.GTE(
            this=exp.Count(this=exp.Distinct(expressions=[exp.column(entity, quoted=True)])),
            expression=exp.Literal.number(k),
        )
        existing = clone.args.get("having")
        if existing:
            combined = exp.And(this=existing.this, expression=k_predicate)
            clone.set("having", exp.Having(this=combined))
        else:
            clone.set("having", exp.Having(this=k_predicate))
        return clone, hidden

    def _select_aliases(self, statement: exp.Select) -> list[str]:
        aliases: list[str] = []
        for projection in statement.expressions:
            if isinstance(projection, exp.Alias):
                aliases.append(_ident(projection.alias))
            elif isinstance(projection, exp.Column):
                aliases.append(_col_name(projection))
            else:
                aliases.append(projection.sql())
        return aliases

    def _ensure_mode2_entity_key(
        self, statement: exp.Select, table: TablePolicy
    ) -> tuple[exp.Select, str | None]:
        if not table.entity_key:
            return statement, None
        selected = {alias.lower() for alias in self._select_aliases(statement)}
        if table.entity_key.lower() in selected:
            return statement, None
        clone = statement.copy()
        quoted = bool(self.policy.document.quoted_identifiers)
        clone.append("expressions", exp.column(table.entity_key, quoted=quoted))
        return clone, table.entity_key

    def _cap_limit(self, statement: exp.Select, max_rows: int) -> exp.Select:
        clone = statement.copy()
        limit = clone.args.get("limit")
        current = None
        if limit is not None:
            try:
                current = int(limit.expression.this)
            except Exception:
                current = None
        if current is None or current > max_rows:
            clone.set("limit", exp.Limit(expression=exp.Literal.number(max_rows)))
        return clone
