from dataclasses import dataclass

import psycopg
from psycopg import sql


@dataclass(frozen=True)
class PayFilter:
    department: str
    grade: str = "any"


class PayrollRepo:
    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    async def _fetch(self, statement, params=None):
        async with await psycopg.AsyncConnection.connect(self.conninfo) as conn:
            cur = await conn.execute(statement, params)
            return await cur.fetchall()

    async def by_department(self, flt: PayFilter):
        statement = "SELECT * FROM payroll WHERE dept = '%s'" % flt.department
        return await self._fetch(statement)

    async def by_grade(self, flt: PayFilter):
        return await self._fetch("SELECT * FROM payroll WHERE grade = %s", (flt.grade,))

    async def totals(self, column: str):
        statement = sql.SQL("SELECT {col}, SUM(net) FROM payroll GROUP BY {col}").format(col=sql.Identifier(column))
        return await self._fetch(statement)

    async def drop_period(self, period: str):
        async with await psycopg.AsyncConnection.connect(self.conninfo) as conn:
            async with conn.cursor() as cur:
                await cur.execute(f"DELETE FROM payslips WHERE period = '{period}'")

    async def count_periods(self, periods):
        holes = sql.SQL(", ").join(sql.Placeholder() * len(periods))
        statement = sql.SQL("SELECT count(*) FROM payslips WHERE period IN ({})").format(holes)
        return await self._fetch(statement, periods)
