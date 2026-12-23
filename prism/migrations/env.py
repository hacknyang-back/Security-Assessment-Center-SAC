"""Alembic 환경. prism.db.migrate()가 연결을 넘겨준다."""
from alembic import context
from sqlalchemy import create_engine

from prism.db import Base

conn = context.config.attributes.get("connection")
if conn is None:  # 명령줄에서 직접 쓸 때
    conn = create_engine(context.config.get_main_option("sqlalchemy.url")).connect()
context.configure(connection=conn, target_metadata=Base.metadata, render_as_batch=True)
with context.begin_transaction():
    context.run_migrations()
