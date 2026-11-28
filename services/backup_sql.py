"""SQL literal encoding and statement splitting shared by manual and scheduled backups.

Dumps are written with MySQL/MariaDB escaping (backslashes, quotes, NUL,
newlines, ^Z escaped), so every value fits on one line and round-trips
exactly under the default SQL mode. The splitter understands quotes,
backslash escapes and comments, so a ``;`` or newline inside a value never
ends a statement (older dumps that stored raw newlines restore correctly).
"""
from datetime import date, datetime, time, timedelta
from decimal import Decimal

_ESCAPES = {
    '\\': '\\\\', "'": "\\'", '"': '\\"', '\0': '\\0',
    '\n': '\\n', '\r': '\\r', '\x1a': '\\Z',
}


def sql_literal(value):
    """Encode a Python value from a pymysql row as a MySQL literal."""
    if value is None:
        return 'NULL'
    if isinstance(value, bool):
        return '1' if value else '0'
    if isinstance(value, (int, float, Decimal)):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value)
        return "X'" + data.hex() + "'" if data else "''"
    if isinstance(value, datetime):
        return "'" + value.isoformat(sep=' ') + "'"
    if isinstance(value, (date, time)):
        return "'" + value.isoformat() + "'"
    if isinstance(value, timedelta):
        total = int(value.total_seconds())
        sign = '-' if total < 0 else ''
        total = abs(total)
        return f"'{sign}{total // 3600:02d}:{total % 3600 // 60:02d}:{total % 60:02d}'"
    text = str(value)
    return "'" + ''.join(_ESCAPES.get(ch, ch) for ch in text) + "'"


def insert_statement(table, columns, row):
    column_list = ', '.join(f'`{col}`' for col in columns)
    values = ', '.join(sql_literal(v) for v in row)
    return f"INSERT INTO `{table}` ({column_list}) VALUES ({values});"


def split_sql_statements(sql):
    """Split a dump into statements without altering the text inside literals.

    Handles '...', "..." and `...` quoting, backslash escapes and doubled
    quotes inside literals, ``-- `` / ``#`` line comments and ``/* */`` block
    comments outside literals.
    """
    statements, buf = [], []
    i, n = 0, len(sql)
    quote = None
    while i < n:
        ch = sql[i]
        if quote:
            buf.append(ch)
            if ch == '\\' and quote != '`' and i + 1 < n:
                buf.append(sql[i + 1])
                i += 2
                continue
            if ch == quote:
                if i + 1 < n and sql[i + 1] == quote:  # doubled quote
                    buf.append(sql[i + 1])
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            buf.append(ch)
        elif ch == '-' and sql.startswith('--', i) and (i + 2 >= n or sql[i + 2] in ' \t\r\n'):
            end = sql.find('\n', i)
            i = n if end == -1 else end
            continue
        elif ch == '#':
            end = sql.find('\n', i)
            i = n if end == -1 else end
            continue
        elif ch == '/' and sql.startswith('/*', i):
            end = sql.find('*/', i + 2)
            i = n if end == -1 else end + 2
            continue
        elif ch == ';':
            statement = ''.join(buf).strip()
            if statement:
                statements.append(statement + ';')
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = ''.join(buf).strip()
    if tail:
        statements.append(tail)
    return statements
