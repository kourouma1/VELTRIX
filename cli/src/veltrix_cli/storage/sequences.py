"""Public numbers that are never given twice (EV-000001, N-0001, H-0001)."""

from sqlalchemy.orm import Session

from veltrix_cli.storage.models import SequenceRow


def next_number(session: Session, name: str) -> int:
    row = session.get(SequenceRow, name, with_for_update=True)
    if row is None:
        row = SequenceRow(name=name, value=0)
        session.add(row)
    row.value += 1
    session.flush()
    return row.value
