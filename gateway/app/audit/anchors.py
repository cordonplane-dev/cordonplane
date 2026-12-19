"""Signed checkpoints. The external sink, not a database pointer, selects the head."""

import asyncio
import hmac
import os
import tempfile
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.audit.hash_chain import canonical_json
from app.core.config import Settings


class AnchorMismatch(Exception):
    """Evidence is malformed, forged or inconsistent with its location."""


class SinkUnavailable(Exception):
    """The configured store could not be read or written safely."""


class Checkpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    tenant_id: UUID
    anchored_seq: int = Field(gt=0, le=2**63 - 1)
    chain_head_hash: str = Field(pattern="^[0-9a-f]{64}$")
    anchored_at: AwareDatetime
    checkpoint_signature: str = Field(pattern="^[0-9a-f]{64}$")

    @property
    def ref(self) -> str:
        # Invert the sequence so the first lexicographic key is always newest.
        return f"{prefix(self.tenant_id)}{2**63 - 1 - self.anchored_seq:019d}.json"

    def encoded(self) -> bytes:
        return canonical_json(self.model_dump())


def prefix(tenant: UUID) -> str:
    return f"anchors/v1/{tenant}/"


class AnchorSink(ABC):
    def __init__(self, settings: Settings):
        self.settings = settings
        self.key = settings.hmac_signing_secret.get_secret_value().encode()

    def sign(self, tenant: UUID, seq: int, head: str) -> Checkpoint:
        fields = {
            "tenant_id": tenant,
            "anchored_seq": seq,
            "chain_head_hash": head,
            "anchored_at": datetime.now(UTC),
        }
        signature = hmac.digest(self.key, canonical_json(fields), "sha256").hex()
        return Checkpoint.model_validate({**fields, "checkpoint_signature": signature})

    def decode(self, tenant: UUID, ref: str, data: bytes) -> Checkpoint:
        try:
            item = Checkpoint.model_validate_json(data)
            payload = canonical_json(item.model_dump(exclude={"checkpoint_signature"}))
            expected = hmac.digest(self.key, payload, "sha256").hex()
            if (
                item.tenant_id != tenant
                or item.ref != ref
                or item.encoded() != data
                or not hmac.compare_digest(expected, item.checkpoint_signature)
            ):
                raise AnchorMismatch
            return item
        except ValueError as exc:
            raise AnchorMismatch from exc

    @abstractmethod
    async def publish(self, item: Checkpoint) -> Checkpoint: ...

    @abstractmethod
    async def read_latest_checkpoint(self, tenant_id: UUID) -> Checkpoint | None: ...


class DisabledSink(AnchorSink):
    async def publish(self, item: Checkpoint) -> Checkpoint:
        raise SinkUnavailable

    async def read_latest_checkpoint(self, tenant_id: UUID) -> None:
        return None


class LocalFileSink(AnchorSink):
    def _latest(self, tenant: UUID) -> Checkpoint | None:
        root = self.settings.audit_anchor_local_dir
        directory = root / prefix(tenant)
        try:
            path = min(
                (p for p in directory.iterdir() if p.suffix == ".json"),
                key=lambda p: p.name,
                default=None,
            )
        except FileNotFoundError:
            return None
        if path is None:
            return None
        if path.is_symlink() or path.stat().st_size > 4096:
            raise AnchorMismatch
        return self.decode(tenant, path.relative_to(root).as_posix(), path.read_bytes())

    def _write(self, item: Checkpoint) -> Checkpoint:
        path = self.settings.audit_anchor_local_dir / item.ref
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Publish only a fully flushed file, without overwriting a competing writer.
        fd, staging = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(item.encoded())
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(staging, path)
            except FileExistsError:
                pass
            if path.is_symlink() or path.stat().st_size > 4096:
                raise AnchorMismatch
            return self.decode(item.tenant_id, item.ref, path.read_bytes())
        finally:
            Path(staging).unlink(missing_ok=True)

    async def publish(self, item: Checkpoint) -> Checkpoint:
        try:
            return await asyncio.to_thread(self._write, item)
        except OSError as exc:
            raise SinkUnavailable from exc

    async def read_latest_checkpoint(self, tenant_id: UUID) -> Checkpoint | None:
        try:
            return await asyncio.to_thread(self._latest, tenant_id)
        except OSError as exc:
            raise SinkUnavailable from exc


def anchor_sink(settings: Settings) -> AnchorSink:
    if settings.audit_anchor_backend == "local_file":
        return LocalFileSink(settings)
    if settings.audit_anchor_backend == "s3_compatible":
        from app.audit.s3 import S3Sink

        return S3Sink(settings)
    return DisabledSink(settings)
