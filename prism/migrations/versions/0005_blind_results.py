"""blind results, masked ai call log

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-25 11:40:00.000000

"""
import copy
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from prism.cloud import tidied
from prism.mask import mask


# revision identifiers, used by Alembic.
revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema. 도중에 멈췄으면(전원이 꺼짐 등) 다시 실행해도 이어서 끝난다. SQLite는 칸을 더하는 일을 되돌리지 않는다."""
    db = op.get_bind()
    db.execute(sa.text("PRAGMA secure_delete = ON"))  # 아래에서 가린 원문이 파일의 빈 곳에 남지 않게 0으로 덮는다
    have = {c["name"] for c in sa.inspect(db).get_columns("ext_runs")}
    for col in (sa.Column('blind', sa.JSON(), server_default='{}', nullable=False), sa.Column('lists', sa.Boolean(), nullable=True), sa.Column('root', sa.String(length=32), nullable=True),
                sa.Column('home', sa.String(length=32), nullable=True)):
        if col.name not in have:
            op.add_column('ext_runs', col)
    # 0.4.0은 AI가 보낸 인자를 JSON 글로 바꾼 뒤에 가려, 따옴표 안의 비밀값이 남을 수 있었다. 남은 기록을 다시 가린다
    calls = sa.table('ai_calls', sa.column('id', sa.Integer), sa.column('target', sa.Text))
    for i, target in db.execute(sa.select(calls.c.id, calls.c.target)).all():
        if target and mask(target) != target:
            db.execute(calls.update().where(calls.c.id == i).values(target=mask(target)))
    # 0.4.0의 수집기는 Kubernetes의 이름을 덜 가렸다. 새 수집기의 자료와 같은 이름이 되게 맞춘다
    reports = sa.table('cloud_reports', sa.column('id', sa.Integer), sa.column('data', sa.JSON))
    for i in db.scalars(sa.select(reports.c.id)).all():
        data = db.scalar(sa.select(reports.c.data).where(reports.c.id == i))
        try:
            new = tidied(copy.deepcopy(data))
        except (KeyError, TypeError, AttributeError):  # 모양이 다른 자료 하나 때문에 올리지 못하면 안 된다. 그 자료는 그대로 둔다
            continue
        if new != data:
            db.execute(reports.update().where(reports.c.id == i).values(data=new))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('ext_runs', schema=None) as batch_op:
        batch_op.drop_column('home')
        batch_op.drop_column('root')
        batch_op.drop_column('lists')
        batch_op.drop_column('blind')
