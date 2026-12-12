"""Durable SQLAlchemy-backed LangGraph checkpointer persisted in Application DB."""

import random
import threading
from collections.abc import Iterator, Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
    writes_sort_key,
)
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.models.app_models import (
    LangGraphCheckpoint,
    LangGraphCheckpointBlob,
    LangGraphCheckpointWrite,
)


class SqlAlchemyCheckpointSaver(BaseCheckpointSaver[str]):
    """Persists LangGraph graph checkpoints, channel blobs, and writes in SQLAlchemy."""

    def __init__(self, db: Session) -> None:
        super().__init__()
        self._lock = threading.Lock()
        bind = db.get_bind()
        engine: Engine = bind.engine if isinstance(bind, Connection) else bind
        is_mem_sqlite = engine.dialect.name == "sqlite" and engine.url.database in (
            None,
            "",
            ":memory:",
        )
        self._buffered_in_memory = is_mem_sqlite
        if is_mem_sqlite:
            # In-memory SQLite shares 1 connection; use an isolated StaticPool store during run
            # and sync rows back to caller session cleanly via sync_to_session().
            cp_engine = create_engine(
                "sqlite://",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
            LangGraphCheckpoint.__table__.create(cp_engine, checkfirst=True)  # type: ignore[attr-defined]
            LangGraphCheckpointBlob.__table__.create(cp_engine, checkfirst=True)  # type: ignore[attr-defined]
            LangGraphCheckpointWrite.__table__.create(cp_engine, checkfirst=True)  # type: ignore[attr-defined]
            self._session_factory = sessionmaker(
                bind=cp_engine, autoflush=False, autocommit=False, expire_on_commit=False
            )
        else:
            self._session_factory = sessionmaker(
                bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
            )

    def sync_to_session(self, db: Session) -> None:
        """Flush buffered in-memory SQLite checkpoint rows back into caller Session."""
        if not self._buffered_in_memory:
            return
        with self._lock, self._session_factory() as src:
            for cp_row in src.execute(select(LangGraphCheckpoint)).scalars().all():
                db.merge(
                    LangGraphCheckpoint(
                        thread_id=cp_row.thread_id,
                        checkpoint_ns=cp_row.checkpoint_ns,
                        checkpoint_id=cp_row.checkpoint_id,
                        parent_checkpoint_id=cp_row.parent_checkpoint_id,
                        checkpoint_type=cp_row.checkpoint_type,
                        checkpoint_blob=cp_row.checkpoint_blob,
                        metadata_type=cp_row.metadata_type,
                        metadata_blob=cp_row.metadata_blob,
                        created_at=cp_row.created_at,
                    )
                )
            for b_row in src.execute(select(LangGraphCheckpointBlob)).scalars().all():
                db.merge(
                    LangGraphCheckpointBlob(
                        thread_id=b_row.thread_id,
                        checkpoint_ns=b_row.checkpoint_ns,
                        channel=b_row.channel,
                        version=b_row.version,
                        value_type=b_row.value_type,
                        value_blob=b_row.value_blob,
                    )
                )
            for w_row in src.execute(select(LangGraphCheckpointWrite)).scalars().all():
                db.merge(
                    LangGraphCheckpointWrite(
                        thread_id=w_row.thread_id,
                        checkpoint_ns=w_row.checkpoint_ns,
                        checkpoint_id=w_row.checkpoint_id,
                        task_id=w_row.task_id,
                        idx=w_row.idx,
                        channel=w_row.channel,
                        value_type=w_row.value_type,
                        value_blob=w_row.value_blob,
                        task_path=w_row.task_path,
                    )
                )
            db.commit()

    def get_next_version(self, current: str | None, channel: None) -> str:
        if current is None:
            current_v = 0
        elif isinstance(current, int):
            current_v = current
        else:
            current_v = int(str(current).split(".")[0])
        next_v = current_v + 1
        next_h = random.random()
        return f"{next_v:032}.{next_h:016}"

    def _load_blobs(
        self,
        session: Session,
        thread_id: str,
        checkpoint_ns: str,
        versions: ChannelVersions,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for channel, ver in versions.items():
            row = session.get(
                LangGraphCheckpointBlob,
                (thread_id, checkpoint_ns, channel, str(ver)),
            )
            if row is None or row.value_type == "empty":
                continue
            result[channel] = self.serde.loads_typed((row.value_type, row.value_blob))
        return result

    def _ordered_writes(
        self,
        session: Session,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> list[tuple[str, str, tuple[str, bytes], str]]:
        rows = (
            session.execute(
                select(LangGraphCheckpointWrite).where(
                    LangGraphCheckpointWrite.thread_id == thread_id,
                    LangGraphCheckpointWrite.checkpoint_ns == checkpoint_ns,
                    LangGraphCheckpointWrite.checkpoint_id == checkpoint_id,
                )
            )
            .scalars()
            .all()
        )
        rows_sorted = sorted(
            rows,
            key=lambda r: writes_sort_key(r.task_path, r.task_id, r.idx),
        )
        return [
            (r.task_id, r.channel, (r.value_type, r.value_blob), r.task_path) for r in rows_sorted
        ]

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)

        with self._lock, self._session_factory() as session:
            if checkpoint_id:
                row = session.get(
                    LangGraphCheckpoint,
                    (thread_id, checkpoint_ns, checkpoint_id),
                )
            else:
                row = (
                    session.execute(
                        select(LangGraphCheckpoint)
                        .where(
                            LangGraphCheckpoint.thread_id == thread_id,
                            LangGraphCheckpoint.checkpoint_ns == checkpoint_ns,
                        )
                        .order_by(LangGraphCheckpoint.checkpoint_id.desc())
                        .limit(1)
                    )
                    .scalars()
                    .first()
                )
            if row is None:
                return None

            cp: Checkpoint = self.serde.loads_typed((row.checkpoint_type, row.checkpoint_blob))
            meta = self.serde.loads_typed((row.metadata_type, row.metadata_blob))
            writes = self._ordered_writes(session, thread_id, checkpoint_ns, row.checkpoint_id)
            return CheckpointTuple(
                config={
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": row.checkpoint_id,
                    }
                },
                checkpoint={
                    **cp,
                    "channel_values": self._load_blobs(
                        session, thread_id, checkpoint_ns, cp["channel_versions"]
                    ),
                },
                metadata=meta,
                pending_writes=[
                    (tid, ch, self.serde.loads_typed(val)) for tid, ch, val, _ in writes
                ],
                parent_config=(
                    {
                        "configurable": {
                            "thread_id": thread_id,
                            "checkpoint_ns": checkpoint_ns,
                            "checkpoint_id": row.parent_checkpoint_id,
                        }
                    }
                    if row.parent_checkpoint_id
                    else None
                ),
            )

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        items: list[CheckpointTuple] = []
        with self._lock, self._session_factory() as session:
            stmt = select(LangGraphCheckpoint).order_by(LangGraphCheckpoint.checkpoint_id.desc())
            if config is not None:
                thread_id = config["configurable"].get("thread_id")
                if thread_id is not None:
                    stmt = stmt.where(LangGraphCheckpoint.thread_id == str(thread_id))
                cp_ns = config["configurable"].get("checkpoint_ns")
                if cp_ns is not None:
                    stmt = stmt.where(LangGraphCheckpoint.checkpoint_ns == str(cp_ns))
                cp_id = get_checkpoint_id(config)
                if cp_id is not None:
                    stmt = stmt.where(LangGraphCheckpoint.checkpoint_id == cp_id)
            if before is not None and (before_id := get_checkpoint_id(before)):
                stmt = stmt.where(LangGraphCheckpoint.checkpoint_id < before_id)

            rows = session.execute(stmt).scalars().all()
            emitted = 0
            for row in rows:
                meta = self.serde.loads_typed((row.metadata_type, row.metadata_blob))
                if filter and not all(meta.get(k) == v for k, v in filter.items()):
                    continue
                if limit is not None and emitted >= limit:
                    break
                emitted += 1
                cp: Checkpoint = self.serde.loads_typed((row.checkpoint_type, row.checkpoint_blob))
                writes = self._ordered_writes(
                    session, row.thread_id, row.checkpoint_ns, row.checkpoint_id
                )
                items.append(
                    CheckpointTuple(
                        config={
                            "configurable": {
                                "thread_id": row.thread_id,
                                "checkpoint_ns": row.checkpoint_ns,
                                "checkpoint_id": row.checkpoint_id,
                            }
                        },
                        checkpoint={
                            **cp,
                            "channel_values": self._load_blobs(
                                session, row.thread_id, row.checkpoint_ns, cp["channel_versions"]
                            ),
                        },
                        metadata=meta,
                        pending_writes=[
                            (tid, ch, self.serde.loads_typed(val)) for tid, ch, val, _ in writes
                        ],
                        parent_config=(
                            {
                                "configurable": {
                                    "thread_id": row.thread_id,
                                    "checkpoint_ns": row.checkpoint_ns,
                                    "checkpoint_id": row.parent_checkpoint_id,
                                }
                            }
                            if row.parent_checkpoint_id
                            else None
                        ),
                    )
                )
        yield from items

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        cp_copy = checkpoint.copy()
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        values: dict[str, Any] = cp_copy.pop("channel_values", {})  # type: ignore[misc]

        with self._lock, self._session_factory() as session:
            for channel, ver in new_versions.items():
                v_type, v_blob = (
                    self.serde.dumps_typed(values[channel]) if channel in values else ("empty", b"")
                )
                session.merge(
                    LangGraphCheckpointBlob(
                        thread_id=thread_id,
                        checkpoint_ns=checkpoint_ns,
                        channel=channel,
                        version=str(ver),
                        value_type=v_type,
                        value_blob=v_blob,
                    )
                )

            cp_type, cp_blob = self.serde.dumps_typed(cp_copy)
            meta_type, meta_blob = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))
            session.merge(
                LangGraphCheckpoint(
                    thread_id=thread_id,
                    checkpoint_ns=checkpoint_ns,
                    checkpoint_id=str(checkpoint["id"]),
                    parent_checkpoint_id=config["configurable"].get("checkpoint_id"),
                    checkpoint_type=cp_type,
                    checkpoint_blob=cp_blob,
                    metadata_type=meta_type,
                    metadata_blob=meta_blob,
                )
            )
            session.commit()

        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": str(checkpoint["id"]),
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = str(config["configurable"]["checkpoint_id"])

        with self._lock, self._session_factory() as session:
            for idx, (channel, val) in enumerate(writes):
                mapped_idx = int(WRITES_IDX_MAP.get(channel, idx))
                existing = session.get(
                    LangGraphCheckpointWrite,
                    (thread_id, checkpoint_ns, checkpoint_id, task_id, mapped_idx),
                )
                if mapped_idx >= 0 and existing is not None:
                    continue
                val_type, val_blob = self.serde.dumps_typed(val)
                session.merge(
                    LangGraphCheckpointWrite(
                        thread_id=thread_id,
                        checkpoint_ns=checkpoint_ns,
                        checkpoint_id=checkpoint_id,
                        task_id=task_id,
                        idx=mapped_idx,
                        channel=channel,
                        value_type=val_type,
                        value_blob=val_blob,
                        task_path=task_path,
                    )
                )
            session.commit()
